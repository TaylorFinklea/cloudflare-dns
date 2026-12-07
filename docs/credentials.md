# Credentials as code

`bootstrap/` is a second, separate OpenTofu root. It creates the Cloudflare tokens the DNS pipeline uses and writes them into the GitHub environment secrets, so no token value is ever copied by hand, and rotating all of them is one command.

It is run by the owner from a workstation through `python3 -m bootstrap.run`. No workflow applies it. CI only validates it and runs its tests against mocked providers.

## What it manages

Five account-owned Cloudflare tokens, each with one allow policy and nothing more:

| Token | Permissions | Limited to |
| --- | --- | --- |
| `dns-read` | Zone Read, DNS Read | every zone in the account (inventory must see them all) |
| `dns-write` | Zone Read, DNS Write | the zones the sealed DNS source adopts |
| `r2-plan` | Workers R2 Storage Bucket Item Write | the DNS state bucket |
| `r2-apply` | Workers R2 Storage Bucket Item Write | the DNS state bucket |
| `r2-preview` | Workers R2 Storage Bucket Item Read | the DNS state bucket |

Nineteen GitHub environment secrets: the read token in all three environments, the write token in `dns-apply` only, one storage key pair per environment, and the account ID, bucket and state key in all three. A storage access key ID is its token's ID, and the secret is the SHA-256 of the token's value.

It does not manage `DNS_AGE_IDENTITY`. That key decrypts the DNS source and every plan, so it stays out of this root's state; `age-identity` copies it from Bitwarden to GitHub on standard input.

The account ID and the adopted zone IDs are not typed anywhere. The wrapper checks that `origin` is the pinned repository, fetches its `main`, and reads them from the sealed DNS source as merged there, never from the working tree, so the write token always matches the reviewed scope. When a zone is added or dropped, run `apply` again.

## Where its state lives

The state holds every token value, so it is treated as a credential:

- It lives in its own private R2 bucket. The pipeline's storage tokens are limited to the DNS state bucket and cannot read, replace or delete it.
- OpenTofu encrypts it on the workstation before upload (PBKDF2 and AES-GCM). The configuration enforces encryption and contains no key: the key provider and passphrase arrive only through `TF_ENCRYPTION`, which the wrapper builds from Bitwarden. A plain `tofu apply` in `bootstrap/` fails before it writes anything.
- The passphrase and the one storage key for that bucket are in Bitwarden Secrets Manager, so no machine is special.

## One-time setup

1. Create a second private R2 bucket for the credential state, for example `yourname-dns-credentials`.
2. Create one R2 API token with **Object Read & Write** on that bucket only. Keep its Access Key ID and Secret Access Key for step 4.
3. Generate a passphrase:

   ```sh
   openssl rand -base64 48 | tr -d '\n'
   ```

4. In Bitwarden Secrets Manager, create a secret whose value is this JSON. Note its secret ID.

   ```json
   {
     "repository": "OWNER/REPO",
     "repository_id": 0,
     "dns_state_bucket": "yourname-dns-state",
     "dns_state_key": "dns/production.tfstate",
     "bootstrap_bucket": "yourname-dns-credentials",
     "bootstrap_access_key_id": "from step 2",
     "bootstrap_secret_access_key": "from step 2",
     "state_passphrase": "from step 3"
   }
   ```

   `repository_id` is `gh api repos/OWNER/REPO --jq .id`. Both buckets must be in R2's default jurisdiction, because the pipeline reaches them through the default endpoint.
5. The three GitHub environments must already exist and allow only `main` ([forking.md](forking.md#4-environments-variables-and-secrets)). The wrapper checks this and writes nothing otherwise.

## Each run

1. In the Cloudflare dashboard, create a token that may create account tokens: **Manage Account → Account API Tokens → Create Token → Custom token**, permission **Account → Account API Tokens → Edit**, this account only, with a one-day expiry. It is typed at a hidden prompt and never stored. The wrapper checks that it is active and can see this account's token permissions before OpenTofu starts.
2. From a clean checkout of `main` (the wrapper refuses if `bootstrap/` differs from `origin/main` in any way), with `BWS_ACCESS_TOKEN` in the environment and `gh` signed in to github.com:

   ```sh
   python3 -m bootstrap.run plan  --settings-secret-id <settings id> --identity-secret-id <age identity id>
   python3 -m bootstrap.run apply --settings-secret-id <settings id> --identity-secret-id <age identity id>
   ```

   `apply` shows OpenTofu's plan and waits for you to type `yes`.
3. The first time, also copy the age identity:

   ```sh
   python3 -m bootstrap.run age-identity --settings-secret-id <settings id> --identity-secret-id <age identity id>
   ```

4. Delete the token from step 1, or let it expire.

If Cloudflare refuses to create a token because the creating token lacks a permission it is granting, recreate the token from step 1 with Zone → Zone → Read, Zone → DNS → Edit and Account → Workers R2 Storage → Edit added, and run `apply` again. The five tokens are created one by one, so a refusal can leave some created and recorded in state; the next `apply` finishes the set.

Before OpenTofu starts, the wrapper checks that `bootstrap/` holds no stray file (a `*.tfvars` or override file would outrank the verified settings), that the repository is the one pinned by ID in the settings, that all three environments allow only `main`, and that the reviewed source opens with the identity.

OpenTofu receives its secrets through the process environment only, and that environment is built from scratch: no variable from your shell (`TF_CLI_ARGS`, `TF_LOG`, another workspace) is passed on, and it gets an empty home directory and an empty CLI configuration, so a `.tofurc`, a provider override or an AWS profile on the workstation cannot change what it runs. Two things are unavoidable: both provider plugins can read the whole environment, including each other's credential, and the GitHub credential is your own `gh` login for github.com. Both providers are pinned by checksum.

Do not run `tofu` in `bootstrap/` by hand. Without the wrapper it cannot read or write the state; with the key in your shell, `tofu state pull` and `tofu show` would print every token.

## Rotate

```sh
python3 -m bootstrap.run rotate --settings-secret-id <settings id> --identity-secret-id <age identity id>
```

Every token is replaced: the new generation is created, the secrets are pointed at it, and only then is the old generation deleted. A job holding an old token would fail part-way, so rotation requires the repository variable `DNS_DEPLOY_ENABLED` to be `false`, and refuses while any workflow run is active. It checks both twice: before it asks for the token, and again immediately before the apply. Do not dispatch a workflow by hand while you are approving a rotation; nothing can stop that. Afterwards run a manual plan to prove the new tokens work, then enable deploys again. If a rotation fails part-way, run `rotate` again.

A plain `apply` never rotates: the wrapper reads the generation recorded in state and reuses it.

## When something goes wrong

- **A run fails part-way.** Run `apply` again; it converges.
- **OpenTofu could not save its state.** It leaves `bootstrap/errored.tfstate`, encrypted like the real state, and `plan`, `apply` and `rotate` refuse to run until `recover` has pushed it. OpenTofu cannot push an encrypted file itself, so `recover` decrypts it in memory and hands it to the backend over a pipe; it needs no Cloudflare token.
- **The passphrase or the state is lost.** Delete the state object in the credential bucket, delete every account token whose name starts with `cloudflare-dns ` in the Cloudflare dashboard, and run `apply`. Nothing else depends on the old state.
- **GitHub and Cloudflare disagree.** GitHub never returns a secret's value, so OpenTofu cannot detect a secret edited by hand. Run `rotate` to put everything back in step.
