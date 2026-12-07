# Fork this for your own Cloudflare account

The code has no built-in owner, repository, bucket or key. Each deployment supplies them as GitHub variables and secrets. Forks never inherit those, so every privileged workflow in a fresh fork fails closed until you configure it.

The sealed bundle `live/dns-source.json.age` is my real DNS source, encrypted to my key; you cannot open it and should replace it with your own in step 6. `example/` is a synthetic zone that shows the three plaintext files the bundle contains. Never point a fork at someone else's zones or state.

## What you need

- A Cloudflare account with the zones you want to manage, and R2 enabled.
- A GitHub repository (public or private) that you control. Only its owner can start privileged runs.
- [`age`](https://github.com/FiloSottile/age) 1.1 or later, and the [Bitwarden Secrets Manager CLI](https://bitwarden.com/help/secrets-manager-cli/) (`bws`), both installed locally.
- Python 3.12 and OpenTofu 1.13.2 if you want to run the tests and validation locally.

## 1. State bucket

Create a dedicated private R2 Standard bucket, for example `yourname-dns-state`, with public access disabled. Choose a state key such as `dns/production.tfstate`. The `history/` and `probe/` prefixes are reserved for recovery snapshots and the backend probe. Optionally add an R2 bucket-lock rule on `history/` only; never put one on the state or `.tflock` objects.

The pipeline needs three storage tokens on that bucket only: **Object Read & Write** for `dns-plan` and for `dns-apply` (state locking writes lock objects), and **Object Read only** for `dns-preview`. [Credentials as code](credentials.md) creates them for you.

## 2. Cloudflare API tokens

| Token | Permissions | Zone scope | Stored in |
| --- | --- | --- | --- |
| Read | `Zone:Read`, `DNS:Read` | All zones in the account | all three environments |
| Write | `Zone:Read`, `DNS:Write` | Only the zones you adopt | `dns-apply` only |

You do not have to keep hand-made tokens. A fresh fork has no sealed source yet, and `bootstrap/` reads its zone scope from the sealed source on `main`, so make the tokens by hand for the first adoption (steps 5 to 7). Once that is done, run [`bootstrap/`](credentials.md): it creates all five tokens with exactly these permissions, writes them and the three identifiers into the environment secrets, and you delete the hand-made ones.

## 3. age key in Bitwarden Secrets Manager

The age identity decrypts the sealed DNS source, plans and inventory. Its canonical copy lives in Bitwarden Secrets Manager, so reviewing a plan doesn't depend on any one machine.

```sh
umask 077
dir=$(mktemp -d)
age-keygen -o "$dir/dns-age.key"       # prints "Public key: age1..."
```

1. In the Bitwarden Secrets Manager web app, create a secret named `DNS_AGE_IDENTITY` and paste the full contents of `$dir/dns-age.key`. Note the secret's ID. Pasting into the web app avoids putting the key in a shell command's arguments.
2. Copy the same file into GitHub as an environment secret on all three environments, read from stdin: `gh secret set DNS_AGE_IDENTITY --env dns-plan < "$dir/dns-age.key"`, then the same with `--env dns-apply` and `--env dns-preview`. Each of those jobs decrypts the sealed source.
3. Delete the local file: `rm -P "$dir/dns-age.key" 2>/dev/null || shred -u "$dir/dns-age.key"; rmdir "$dir"`.

The public key (`age1...`) is not secret. It becomes the `DNS_AGE_RECIPIENT` variable.

## 4. Environments, variables and secrets

Create environments `dns-plan`, `dns-apply` and `dns-preview`. Under **Deployment branches and tags**, choose *Selected branches and tags* and add exactly one rule: branch `main`. The guard job verifies this through the API and refuses to start otherwise. Do not add required reviewers if you use automatic deploys: a run waiting for approval blocks previews or lets a plan go stale.

Protect `main` with a ruleset: require pull requests, require the status check `result` (from **DNS plan preview**), block force pushes and deletion, and allow no bypass. Anyone who can push to `main` can change what the privileged workflows run.

**Repository variables.** The guard jobs run outside an environment, so these must be set at repository level:

| Variable | Value |
| --- | --- |
| `DNS_OWNER_LOGIN` | Your GitHub login, with the exact capitalisation GitHub shows |
| `DNS_REPOSITORY_ID` | `gh api repos/OWNER/REPO --jq .id` |
| `DNS_AGE_RECIPIENT` | The `age1...` public key |
| `DNS_DEPLOY_ENABLED` | `true` to preview pull requests and deploy on merge; `false` freezes both |
| `DNS_DEPLOY_RESUME_AFTER` | Unset. After a deploy fails while applying, set it to that run's ID once DNS and state are reconciled. A re-run of the failed run does not clear it |
| `DNS_INVENTORY_ENABLED`, `DNS_BACKEND_PROBE_ENABLED`, `DNS_PLAN_ENABLED`, `DNS_APPLY_ENABLED`, `DNS_AUTOMATION_ENABLED` | `true` only while you intend to use that manual workflow |

**Environment secrets** (all but `DNS_AGE_IDENTITY` are written by [credentials as code](credentials.md), and that one by its `age-identity` command):

| Environment | Secrets |
| --- | --- |
| `dns-plan` | `DNS_PLAN_CLOUDFLARE_READ_TOKEN`, `DNS_PLAN_R2_ACCESS_KEY_ID`, `DNS_PLAN_R2_SECRET_ACCESS_KEY`, `DNS_AGE_IDENTITY` |
| `dns-apply` | `DNS_APPLY_CLOUDFLARE_READ_TOKEN`, `DNS_APPLY_CLOUDFLARE_WRITE_TOKEN`, `DNS_APPLY_R2_ACCESS_KEY_ID`, `DNS_APPLY_R2_SECRET_ACCESS_KEY`, `DNS_AGE_IDENTITY` |
| `dns-preview` | `DNS_PREVIEW_CLOUDFLARE_READ_TOKEN` (the read token), `DNS_PREVIEW_R2_ACCESS_KEY_ID`, `DNS_PREVIEW_R2_SECRET_ACCESS_KEY` (a third R2 token with **Object Read only** on the bucket), `DNS_AGE_IDENTITY` |
| all three | `R2_ACCOUNT_ID` (your 32-hex Cloudflare account ID), `R2_STATE_BUCKET`, `R2_STATE_KEY` (for example `dns/production.tfstate`) |

Never create repository- or organization-level copies of these secrets.

## 5. Probe the backend

Set `DNS_BACKEND_PROBE_ENABLED=true` and run **Probe DNS R2 backend**. It proves native lock contention, lock release and conditional writes on disposable `probe/` keys, then cleans up. Set the flag back to `false`.

## 6. Inventory and reviewed source

1. Set `DNS_INVENTORY_ENABLED=true` and run **DNS inventory (encrypted)**.
2. Download its artifact, unzip it to a directory, and decrypt it:

   ```sh
   export BWS_ACCESS_TOKEN=...   # e.g. from your OS keychain; never commit it
   python3 -m scripts.review_artifact ~/Downloads/cloudflare-dns-inventory-RUNID --bws-secret-id <secret-id>
   ```

   This writes `.private/review/inventory.json`, which Git ignores.
3. Write `.private/source/account-scope.json` with `"format_version": 1`, your `account_id`, `"scope_complete": true`, and one entry per zone (`id`, `name`, `status`, `disposition`). Active zones are `adopt`. Inactive zones are `outside_scope` and need a `reason`.
4. Write `.private/ownership.json` (the generator's input) with `format_version: 1`, every `zone_id/record_id` in `inventory_ids`, and one `records` entry for each:
   - ordinary records: `{"disposition": "ordinary_dns", "expected_type": "<type>"}`;
   - records the API marks `read_only` for another service: `{"disposition": "external_service", "expected_type": ..., "expected_metadata": <the record's exact meta>, "owner": ..., "reason": ...}`. Never import service-owned records as ordinary DNS.
5. Copy the inventory to `.private/inventory.json`, then run `python3 scripts/cloudflare_dns.py generate`. Move `.private/generated.tf.json` to `.private/source/zones/records.tf.json` and `.private/generated-ownership.json` to `.private/source/ownership.json`.
6. Seal it: `DNS_AGE_RECIPIENT=age1... python3 -m scripts.sealed_source seal --bws-secret-id <secret-id>`. This validates the source with OpenTofu, checks that none of your identifiers appears in a tracked file, and writes `live/dns-source.json.age`.
7. Run `python3 -m unittest discover -s tests`, then open a pull request and merge it.

`RETIREMENT_SETTINGS` in `scripts/config_check.py` is empty, so no record can be deleted through the pipeline. To retire records later, pin their exact IDs there in a reviewed change, as [adoption.md](adoption.md#destruction-drift-and-recovery) describes.

## 7. Adopt with an import-only plan

1. Set `DNS_PLAN_ENABLED=true` and `DNS_AUTOMATION_ENABLED=true`. Dispatch **DNS saved plan (encrypted)** with mode `import-only`. State must not exist yet.
2. Review it:

   ```sh
   python3 -m scripts.review_artifact ~/Downloads/dns-plan-RUNID --bws-secret-id <id> --expect-plan-sha <sha from run log>
   ```

   Inspect it with `tofu show .private/review/dns.tfplan` from an initialized checkout. Every action must be an import with no DNS change.
3. Set `DNS_APPLY_ENABLED=true` and dispatch **Apply approved DNS plan** with mode `import-only`, the plan run ID, the artifact ID, the source SHA, the plan SHA-256, and the confirmation `APPLY <sha256> import-only`. This writes state using the read-only DNS token.
4. Run a `normal` plan and confirm it is a no-op. Set the enable flags back to `false` until you need them.

Then set `DNS_DEPLOY_ENABLED=true`. From then on, follow [adoption.md](adoption.md#make-a-change) for each change: open a pull request with the re-sealed source, wait for the preview, and merge.
