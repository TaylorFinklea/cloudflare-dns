<p align="center">
  <img src="docs/brand/logo.webp" alt="cloudflare-dns logo" width="128" />
</p>

# Cloudflare DNS as reviewed code

This repository runs my production Cloudflare DNS with [OpenTofu](https://opentofu.org/) and GitHub Actions: a change is planned on its pull request and applied when the pull request merges, and only if the plan made after the merge matches the one that was previewed. The repository is public, but the real zone is committed only as one [age](https://age-encryption.org/)-encrypted file, the sealed source, so it shows the whole pipeline without showing the inventory.

[`example/`](example/) holds a synthetic two-zone account in the same format, and [docs/forking.md](docs/forking.md) explains how to run the pipeline against your own account.

## Architecture

```mermaid
flowchart TB
  subgraph Owner["Owner's machine"]
    Edit["Decrypt, edit, diff, re-seal<br/>scripts/sealed_source.py"]
  end
  BW[("Bitwarden Secrets Manager<br/>age identity, canonical copy")]
  subgraph GitHub["GitHub: public repository"]
    PR["Pull request<br/>changes only live/dns-source.json.age"]
    Validate["validate.yml<br/>no credentials, example zone"]
    Preview["dns-preview.yml<br/>main's code plans the PR's bundle<br/>read-only, no state lock"]
    Main["main"]
    Deploy["dns-deploy.yml<br/>plan, require matching preview,<br/>apply that exact plan once"]
  end
  subgraph Cloudflare
    R2[("R2 bucket<br/>state, lock, snapshots")]
    DNS["DNS zones"]
  end
  BW -. key .-> Edit
  Edit --> PR
  PR --> Validate
  PR --> Preview
  Preview -- "check required by the main ruleset" --> Main
  Main --> Deploy
  Preview -. "encrypted plan as evidence" .-> Deploy
  Preview -. "reads" .-> R2
  Preview -. "reads" .-> DNS
  Deploy <--> R2
  Deploy -- "reads, then writes with a separate token" --> DNS
```

The three design calls that shape everything else:

1. **The zone is public code that nobody can read.** Records, ownership manifest and account scope are one encrypted file. Because a pull request then shows only "binary file changed", two controls replace the readable diff. A strict schema runs before OpenTofu parses the source and accepts nothing but plain DNS records and import blocks: no providers, no data sources, no template expressions. A leak check derives the real identifiers (zone names, Cloudflare IDs, record values) from the decrypted source and refuses to seal a new bundle while one appears in any other tracked file. Every plan repeats the check as a backstop.
2. **Unmerged pull-request code never runs with credentials, and merging approves exactly what was previewed.** The preview runs `main`'s code and treats the pull request as data: one size-capped Git blob. A pull request may change the sealed source only if I opened it from this repository and it changes nothing else. After the merge, the deploy applies a change only when a successful preview covers the same source, pipeline code, policy and record-level changes, including each record's value before the change.
3. **One exact plan is applied once, or nothing is.** A plan is a binary artifact bound to its commit, the state fingerprint, a fingerprint of live DNS and the policy that checked it. Apply never replans. It refuses stale state, stale `main`, changed live DNS and a second attempt. Deletes are rejected unless a reviewed change pins the exact record IDs.

More detail: [architecture](docs/architecture.md), [threat model](SECURITY.md).

## How it runs

There is no server. GitHub-hosted runners do the work, and state lives in a private Cloudflare R2 bucket with OpenTofu's native S3 locking.

| Workflow | Trigger | Credentials | Does |
| --- | --- | --- | --- |
| `validate` | every pull request, including forks, and pushes to `main` | no deployment credentials | `tofu fmt`, `tofu validate`, full validation of the example zone, the unit test suite |
| `dns-preview` | pull request (`pull_request_target`) | read-only DNS token, read-only state key, age key | plans the pull request's sealed source with `main`'s code; publishes counts; keeps the encrypted plan |
| `dns-deploy` | every push to `main`, while `DNS_DEPLOY_ENABLED` is `true` | plan job: read DNS token, state key, age key; apply job: the same plus the write DNS token | plans; requires a matching preview for any change; applies that plan once |
| `dns-plan`, `dns-apply` | manual, owner only | as the deploy's two jobs; the bootstrap import runs in the plan environment, which holds no write token | bootstrap and recovery, with a typed `APPLY <sha256> <mode>` confirmation |
| `dns-inventory`, `dns-backend-probe` | manual, owner only | read DNS token / state key | full encrypted inventory; lock and conditional-write probe on throwaway keys |

To change a record I run `python3 -m scripts.sealed_source open --bws-secret-id <id>`, edit the plaintext copy, review the output of the `diff` subcommand, re-encrypt with the `seal` subcommand, and open a pull request with the new file. The secret ID names the age key in Bitwarden. [docs/adoption.md](docs/adoption.md) is the runbook.

Where the sensitive things live:

| Kept out of readable Git | Where it lives |
| --- | --- |
| Records, zone names, Cloudflare IDs | `live/dns-source.json.age`, encrypted to my age key |
| age decryption key | Bitwarden Secrets Manager (canonical copy), plus an environment secret for the preview, plan and apply jobs |
| Cloudflare API tokens (separate read and write) | GitHub environment secrets, environments restricted to `main`; created and rotated by [`bootstrap/`](docs/credentials.md), never pasted by hand |
| R2 state credentials, account ID, bucket, state key | GitHub environment secrets |
| OpenTofu state and recovery snapshots | Private R2 bucket |
| Saved plans and raw inventory | Actions artifacts, age-encrypted, kept 1 day (previews 7 days) |
| Owner login, repository ID, age public key | Repository variables, so a fork supplies its own |

Every privileged workflow starts with a job that holds no deployment secrets (`guard`, or `gate` for previews). It checks the event, the actor, the triggering actor, the ref, the run attempt and the pinned repository ID, and that each environment about to be entered allows only `main`. The preview's gate applies these checks whenever the pull request changes the sealed source; otherwise no privileged job runs. The plan, preview and apply runners check the trigger again before they use a credential.

## How I know it's healthy

- **Drift.** While deploys are enabled, every push I make to `main` plans against live DNS and state, and each plan reconciles the complete account inventory first: an unknown zone, an unknown record, or an ordinary record that a Cloudflare service has taken over blocks the plan. A plan that would change DNS without a matching preview fails the run.
- **Logs.** Actions logs and summaries show counts and digests only. OpenTofu output stays in private files on the runner; plans and inventory leave it encrypted.
- **Alerts.** GitHub's failed-run notification is the only alert. There is no scheduled drift check and no external monitor, so drift that appears between pushes is found at the next push or the next manual plan.
- **Backups.** An apply snapshots the existing state before it starts, and the new state after it succeeds, under `history/` in R2. Snapshot keys include the content digest and are written only if absent, so one never overwrites another. They are ordinary objects, not write-once storage. R2 has no object versioning, so these snapshots are the recovery path.
- **Stopping on doubt.** If an apply starts and does not finish, the next deploy refuses to plan and names the run. It resumes only after I confirm DNS and state agree.

One thing that broke: the first backend check that reached real R2 stopped with an assertion failure. The bootstrap logic had been written from a reading of the OpenTofu S3 backend source, which seemed to say that initializing a workspace writes an empty state object, and it expected that object. In fact the backend always treats the `default` workspace as existing and writes nothing, so the expected object never appeared. Production state and DNS were untouched. The fix pinned `TF_WORKSPACE=default`, reversed the rule (bootstrap now requires state to stay absent through init, plan and the pre-apply checks, and any object that appears stops it), and corrected the test fixtures, which had modelled the assumption instead of the backend. The lesson I kept: probe the real service with disposable objects before trusting a reading of its source.

## How it was built

AI coding agents (Claude Code and OpenAI Codex) wrote nearly all of the code, tests and documentation. I set the requirements and made the decisions: OpenTofu and GitHub Actions over a hosted Terraform service, what counts as safe to publish, encrypting the zone in place, deploying on merge, and every credential and production approval. Every production plan and apply to date was started by me.

The work was reviewed by models that did not write it:

- **Design review before code.** For the larger changes, a second model family reviewed the written design first.
- **Independent diff reviews.** Diffs were reviewed before commit by reviewers with no part in writing them, at least one from a different model family. Reviewers report findings only. Each finding is checked against the source and then fixed or rejected with a reason.
- **Tests at two levels.** Runner tests execute the real plan, preview, deploy and apply code paths with Cloudflare, R2, the GitHub API and the OpenTofu binary simulated. Separate tests use the real tools: OpenTofu validates the example zone, the `age` binary seals and opens bundles, and the pull-request gate runs against real Git repositories.

Reviews changed the design more than once. A plan review pointed out that an encrypted source nobody can read in a pull request could carry a provider block or a data source, which led to the strict schema. Another found that a required status check alone would let a pull request change the policy that runs after its own merge, which led to binding each deploy to a matching preview. A diff review caught that re-running a failed deploy would have hidden the failed apply from the automatic stop. Reviewers were also wrong sometimes: one reported a string-escaping bug that a test against the real parser disproved, and that finding was rejected.

## Run it yourself

Requirements: Python 3.12 (what CI uses), OpenTofu 1.13.2, and `age`; without `age` the encryption round-trip tests are skipped.

```sh
git clone https://github.com/TaylorFinklea/cloudflare-dns.git
cd cloudflare-dns
tofu init -backend=false -lockfile=readonly
python3 -m scripts.validate_source example      # validates the synthetic zone with OpenTofu
python3 -m unittest discover -s tests           # no credentials, no network
```

To run the pipeline for your own zones, follow [docs/forking.md](docs/forking.md). A fresh fork does nothing privileged: it has none of the variables or secrets, so every guard fails closed until you configure your own.

## Layout

| Path | Purpose |
| --- | --- |
| `live/dns-source.json.age` | The real source, encrypted: the three files below in one bundle |
| `example/zones/records.tf.json` | Ordinary DNS records and their import blocks (synthetic) |
| `example/account-scope.json` | Every zone in the account and its disposition |
| `example/ownership.json` | Per-record ownership: ordinary DNS, or excluded because a Cloudflare service owns it |
| `scripts/` | Sealing, leak check, inventory, validation, plan policy and pipeline orchestration (standard-library Python plus boto3 for R2) |
| `tests/` | Safety tests on synthetic data |
| `.github/workflows/` | The seven workflows above |
| `bootstrap/` | A separate OpenTofu root, run locally, that creates the pipeline's Cloudflare tokens and writes the GitHub secrets ([credentials as code](docs/credentials.md)) |
| `docs/` | [Architecture](docs/architecture.md), [runbook](docs/adoption.md), [credentials](docs/credentials.md), [fork guide](docs/forking.md) |

## License and status

[MIT](LICENSE). In production for my own zones, with one maintainer. Issues and pull requests are welcome for the pipeline; only my own pull requests can change the sealed zone, by design. Please report security problems privately as [SECURITY.md](SECURITY.md) describes.
