# Security

## Reporting

Please report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/TaylorFinklea/cloudflare-dns/security/advisories/new), not in a public issue or pull request.

## Threat model

This repository is public and manages production DNS. The real records, zone names, zone and record IDs, the account ID and service-ownership metadata are committed only inside an age-encrypted bundle. That holds for the whole published history: the repository was published from a fresh history after the source was sealed, and the earlier private history that held the plaintext inventory is not part of it. DNS answers themselves remain publicly resolvable; the encryption hides the inventory, not the answers. The design assumes anyone can read the source, workflow logs and artifact listings, and that anyone can open pull requests.

| Concern | Control |
| --- | --- |
| Pull requests run attacker-controlled code | `validate` receives no secrets. The preview runs on `pull_request_target` with `main`'s code only: the pull request is never checked out, and is read as one size-capped, schema-checked Git blob. Its gate job holds no secrets and lets only the owner's own pull requests from this repository change the sealed source. Every privileged job requires the configured owner as both actor and triggering actor, first attempt, in the context of `main`. |
| The preview is abused to damage production | It has its own environment with a read-only DNS token and read-only state credentials, plans without the state lock, and never applies. |
| A merge applies something that was never reviewed | A deploy applies a change only when a successful preview covers the same sealed source, pipeline code, policy, provider lock and normalized changes (before- and after-values), and the previewed pull request is the owner's and was merged into `main`. A pull request that changes the source may change nothing else, so pipeline changes cannot ride along. |
| A workflow on another branch reaches credentials | Credentials are environment secrets only. Both environments allow branch `main` only, and a guard job checks that policy through the API before any secret-bearing job runs. |
| The real DNS inventory is readable in a public tree | The source is one age-encrypted bundle, decrypted only on the runner and on the owner's machine. A leak check derives the real identifiers from it and refuses to seal, or to plan, while any appears in another tracked file. |
| A sealed source cannot be reviewed in a pull request, so it could smuggle in code | Before OpenTofu parses it, a strict schema accepts only `cloudflare_dns_record` resources and import blocks, and rejects providers, data sources, other resources and template expressions. The plan policy still rejects every change that is not a reviewed DNS change. The owner reviews the plaintext diff locally before sealing. |
| Artifacts are readable by anyone signed in to GitHub | Plans, manifests and inventory are age-encrypted to the owner's key before upload. Plans and inventory are kept 1 day, previews 7 days. The identity is stored in Bitwarden Secrets Manager and in the preview, plan and apply environments. |
| Decryption key leaks inside the runner | The identity is removed from the process environment before any child process starts, so OpenTofu does not inherit it, and reaches `age` only on stdin, never in argv or a file. Same-user processes on the runner can still read the step's initial environment, as with every Actions secret; the pinned OpenTofu and provider lockfile limit what runs there. |
| A forged ciphertext is substituted | Apply authenticates the artifact through the GitHub API (producing run, workflow, commit, ZIP digest), then checks the decrypted plan against the owner-approved SHA-256 and the manifest bindings. |
| An apply fails part-way and the next merge applies on top of it | The deploy reads its own history first. After an apply step that did not finish cleanly it stops, and resumes only when the owner names that run in `DNS_DEPLOY_RESUME_AFTER`. |
| A plan is replayed or goes stale | A deploy applies only the plan from its own run, on the first attempt. A manual apply requires that the apply-run history shows no earlier attempt for the same plan. In both, `main`, state and the live DNS fingerprint must be unchanged since planning. |
| An unintended destroy or service takeover | `prevent_destroy`, a DNS-only plan policy, and a complete per-record ownership manifest that excludes service-owned records. |
| Tokens are copied by hand, over-scoped, or never rotated | `bootstrap/` creates the five tokens as code with one narrow policy each and writes them straight into the environment secrets. The write token is limited to the zones the sealed source adopts. Rotation is one command and refuses to run while a workflow is active. |
| The state that holds the token values is read or replaced | It lives in its own bucket that no pipeline token can reach, encrypted on the owner's machine before upload; the configuration refuses to run without the key, which exists only in Bitwarden. No workflow applies that root. |
| Log leakage | OpenTofu output goes to private runner files. Logs show counts and digests only. |

Repository administrators and anyone who can push to `main` are trusted principals. Protect `main` with a ruleset that requires pull requests, requires the `result` check of **DNS plan preview**, and allows no bypass.
