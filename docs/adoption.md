# Adopt and operate DNS through GitHub

All production plans and applies run in GitHub Actions. Do not run a local `tofu apply` for this repository.

## Establish the baseline

1. Confirm the account and every active/moved zone independently of the deployment token. Capture a fresh paginated API inventory using the read-only inventory workflow. Reconcile names, IDs, account and status with that independently approved scope; a scoped token can omit zones.
2. Preserve the raw snapshot in ignored private storage. Prepare `account-scope.json`, `ownership.json`, and ordinary DNS configuration at `zones/records.tf.json` under the private source directory `.private/source/`. Every composite zone/record ID must be accounted for exactly once. Externally managed or moved objects remain explicit exceptions with current metadata and a reason. Do not edit the raw snapshot to drop failures.
3. Review record bytes, TTL, proxy status, priorities, comments, tags, settings and structured data. Check every existing Terraform/OpenTofu/app state owner. Do not import one remote object into multiple states or take over a Worker domain from its app.
   The owner must explicitly approve each external entry's parent and ownership evidence (service metadata, existing state/configuration, or the approved moved-zone exception). A generic free-text reason is insufficient evidence for excluding an ordinary record. The reviewed manifest records that per-entry decision; metadata alone cannot identify every external state owner.
4. Configure the approved main-only environments and scoped credentials. Verify the private R2 backend's identity and native-lock contention/release using a disposable probe object. Verify backup creation and the actual history-prefix retention policy before relying on recovery.
5. Seal the reviewed configuration and scope with `python3 -m scripts.sealed_source seal` and commit the resulting `live/dns-source.json.age`. Run an **import-only** plan through GitHub. Its exact `(remote import ID, resource address)` set must equal the full ordinary-record source set, with zero creates, updates, deletes or replacements. Missing/partial previous state requires explicit reconciliation, not a blind retry.
   Use only the pinned default workspace. The first import run requires remote state to remain absent through initialization, planning and pre-apply checks. The saved plan binds that absence and bootstrap provenance. An unexpected state object, even an empty one, requires explicit reconciliation; never automatically delete or reset production state to obtain a retry.
6. Review the private saved plan, its exact source SHA, run/artifact IDs and binary digest. Authorize the import-only apply through GitHub with read-only Cloudflare credentials. This writes state but must not modify DNS.
7. Capture a fresh full inventory and a normal no-change plan. Compare all IDs/properties and service-owned exceptions to the baseline. An empty root or token-visible subset cannot establish adoption.

## Make a change

The real source is committed only as the encrypted bundle `live/dns-source.json.age`. To change a record:

1. `python3 -m scripts.sealed_source open --bws-secret-id <id>` fetches the age identity from Bitwarden Secrets Manager and decrypts the bundle to `.private/source/`, which Git ignores.
2. Edit the specific resource in `.private/source/zones/records.tf.json`, and the ownership manifest when the set of records changes.
3. `python3 -m scripts.sealed_source diff --bws-secret-id <id>` prints the plaintext change against `origin/main`. Review it here: the pull request shows only that a binary file changed.
4. `python3 -m scripts.sealed_source seal --bws-secret-id <id>` validates the source with OpenTofu, refuses if any real zone name, hostname, record value or Cloudflare ID appears in a tracked file, encrypts, and checks that the new bundle opens with the deployment identity.
5. Commit the bundle on a branch of this repository and open a pull request that changes only that file. Describe the intended before/after behaviour without naming real hosts.
6. Wait for **DNS plan preview**. It plans the pull request's source against production using `main`'s code and read-only credentials. Its summary shows how many records would be created, updated and deleted. To read the plan itself, download the `dns-preview-<digest>` artifact and run `python3 -m scripts.review_artifact <dir> --bws-secret-id <id> --expect-plan-sha <sha from the run summary>`. Consider service impact and caching/TTL effects.
7. Merge. **DNS deploy** plans again from `main` and applies the change, provided that plan matches the preview exactly. Planning or applying pull-request code with deployment credentials is prohibited and never happens: the preview runs `main`'s code on the pull request's data.

If the deploy refuses because nothing matching was previewed, nothing is applied. This happens when DNS was edited in the dashboard between preview and merge, when pipeline code changed in between, or when the preview is older than 7 days. The source is already on `main`, so a new preview needs a new pull request that changes the bundle again; otherwise use the manual path below.

### Manual path: bootstrap and recovery

Set `DNS_DEPLOY_ENABLED=false` first if automatic deploys must stay frozen. Run **DNS saved plan (encrypted)** from `main`, decrypt and review its artifact with `scripts.review_artifact`, then dispatch **Apply approved DNS plan** with the full source commit, producer run/artifact IDs, mode, saved-plan SHA-256 and the typed confirmation. The approved apply uses the separate DNS Write credential and a locked backend; it never silently replans. If source/state/ownership changes, produce and approve a new plan.

Avoid dashboard DNS edits while an approved plan is awaiting apply. An emergency edit invalidates the old approval and requires reconciliation and a fresh plan. The final inventory check narrows the race with external edits; GitHub, R2 and Cloudflare DNS do not provide one atomic transaction across all three services.

Verify authoritative responses and the affected service, then a fresh normal no-change plan. Do not treat workflow success alone as complete DNS verification.

## Destruction, drift and recovery

Deletes/replacements are denied by default, with `prevent_destroy` on generated resources. An intentional removal needs a separate exact owner decision, backup and reviewed exception. Removing a resource block also removes its lifecycle protection, so the plan policy remains essential.

No retirement is approved at present: `RETIREMENT_SETTINGS` in `scripts/config_check.py` is empty, so any `retirements` block is rejected. Approving one is a reviewed code change that pins the exact zone/record IDs and their settings shapes there, alongside a `retirements` block in the ownership manifest. The resource and import blocks are removed from the source; the manifest binds each zone/record ID, Terraform address, API inventory before-values, and the pinned provider's observed before-values. The provider representation is explicit per record, including its settings shape; no defaults are inferred. The normal planner permits only those pure delete actions when every matching address and ID remains in the verified production state and the fresh full inventory still matches. Replacements, partial sets, additional mutations, changed values, or additional deletes fail closed. The exception is included in the saved-plan scope hash and is checked again when the saved plan is applied; the normal state backup, inventory fingerprint, main-commit check, artifact digest, and exact saved-plan apply remain required.

After the state no longer contains any of the retired addresses, the pipeline treats the retirement as complete. Its next normal plan must find every retired ID absent from the complete live inventory and permits no delete through the old exception. A partial state set or any reappearing record, including a new record with the retired name, blocks the plan. The repository does not reset or edit production state to consume the exception.

Every plan reconciles the complete API inventory against the reviewed scope and ownership, so it also detects unmanaged records and zones. Do not automatically undo emergency dashboard fixes. If an owner authorizes an emergency repair, record the actual IDs and reconcile desired configuration before a new plan.

If a deploy fails after it started applying, DNS may have changed while state did not, or the reverse. The deploy pipeline stops itself: the next deploy refuses to plan and names the failed run. You can also freeze everything with `DNS_DEPLOY_ENABLED=false`. Inspect live DNS (run the inventory workflow), the R2 state object, the `history/` snapshots taken before and after, and whether a `.tflock` object remains. Reconcile, then use the manual path to review a fresh recovery plan. When DNS and state agree again, set `DNS_DEPLOY_RESUME_AFTER` to the failed run's ID to let automatic deploys continue. Do not re-run the failed run (it is refused), and do not revert the Git commit blindly: a revert is itself a DNS change that needs a preview.

R2 snapshots are private recovery data. Restoring a state object changes the planning baseline and needs a new plan; reverting Git does not automatically restore DNS. A failed/partial/uncertain apply must stop. Inspect current DNS, state and apply-run history before proceeding, and never retry the old saved plan automatically. Do not delete a live DNS record to undo a mistaken import.
