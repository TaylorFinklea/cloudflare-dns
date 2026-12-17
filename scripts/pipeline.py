"""OpenTofu plan/apply orchestration for manually dispatched GitHub Actions; artifacts leave the runner encrypted."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scripts import leak_check, pr_source, sealed_source, settings
from scripts.age_crypto import CryptoError, decrypt_file, encrypt_file
from scripts.check_backend import BackendError, check_backend
from scripts.cloudflare_dns import SafeError, _atomic_private_write, _ensure_private_dir, collect_inventory
from scripts.config_check import validate_config
from scripts.github_api import download_archive, fetch_approved_plan, verify_not_previously_applied, get_json
from scripts.live_inventory import inventory_fingerprint
from scripts.plan_artifact import (ArtifactError, MAX_MANIFEST_BYTES, MAX_PLAN_BYTES, extract_private_payload,
                                   parse_manifest, validate_manifest, validate_preview_evidence,
                                   verify_artifact_metadata, verify_dispatch, verify_run, verify_trigger)
from scripts.plan_policy import PolicyError, check_import_only, check_normal
from scripts.r2_state import StateError, require_same_state, save_immutable_snapshot, state_identity
from scripts.scope_check import validate_record_ownership, validate_scope


ROOT = Path.cwd()
PRIVATE = ROOT / ".private" / "pipeline"
# The reviewed source is committed only as the sealed bundle; it is decrypted here on the runner.
SOURCE_DIR = PRIVATE / "source"
SOURCE = SOURCE_DIR / sealed_source.MEMBERS["records"]
OWNERSHIP = SOURCE_DIR / sealed_source.MEMBERS["ownership"]
SCOPE = SOURCE_DIR / sealed_source.MEMBERS["account_scope"]
TOFU = "tofu"
PLAN_PATH = Path("dns.tfplan")
MANIFEST_PATH = Path("manifest.json")
ENCRYPTED_SUFFIX = ".age"
# The workflow that may produce a plan for each trigger.
WORKFLOWS = {"workflow_dispatch": "dns-plan.yml", "push": "dns-deploy.yml", "pull_request_target": "dns-preview.yml"}
PIPELINE_FILES = ("versions.tf", "backend.tf", ".terraform.lock.hcl", ".gitattributes")
PIPELINE_DIRECTORIES = ("scripts", ".github")
# Step names in dns-deploy.yml that the deploy reads back from its own run history.
PLAN_STEP = "Plan from the sealed source and require a matching preview for any change"
APPLY_STEP = "Apply this run's exact plan once"
MARKER_STEP = "Confirm the apply either never started or finished cleanly"
APPLY_STARTED_MARKER = "dns-apply-started"
PREVIEW_RETENTION_DAYS = 7  # `retention-days` of the preview artifact in dns-preview.yml


def sha_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def private_run(command, cwd, log_path, env=None):
    _ensure_private_dir(log_path.parent)
    with open(log_path, "wb") as log:
        os.chmod(log_path, 0o600)
        result = subprocess.run(command, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT, check=False)
    if result.returncode:
        raise SafeError("OpenTofu command failed; details remain in the private runner workspace.")


def r2_client():
    try:
        import boto3
    except ImportError:
        raise SafeError("Pinned AWS SDK dependency is unavailable.")
    if not os.environ.get("AWS_ACCESS_KEY_ID") or not os.environ.get("AWS_SECRET_ACCESS_KEY"):
        raise SafeError("Required R2 state credentials are missing.")
    account = os.environ.get("R2_ACCOUNT_ID", "")
    bucket = settings.state_bucket()
    if re.fullmatch(r"[0-9a-f]{32}", account):
        endpoint = "https://{}.r2.cloudflarestorage.com".format(account)
        from botocore.config import Config
        client = boto3.client("s3", endpoint_url=endpoint, region_name="auto",
                              config=Config(s3={"addressing_style": "path"}))
        return client, bucket
    raise SafeError("R2 account identity is missing.")


def read_state_bytes(client, bucket, identity):
    try:
        raw = client.get_object(Bucket=bucket, Key=settings.state_key())["Body"].read()
    except Exception:
        raise SafeError("Could not read R2 state bytes; response details were suppressed.")
    if not isinstance(raw, bytes) or hashlib.sha256(raw).hexdigest() != identity.get("sha256"):
        raise SafeError("R2 state bytes changed after identity verification.")
    return raw


def resolve_created_records(client, bucket, state, snapshot, ownership, source):
    planned = ownership.get("planned_creates", {})
    if not planned or not state["exists"]:
        return ownership, source
    try:
        raw = read_state_bytes(client, bucket, state)
        document = json.loads(raw)
        resources = document["resources"]
        if not isinstance(resources, list):
            raise ValueError("invalid resources")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError, AttributeError):
        raise SafeError("R2 state cannot resolve reviewed DNS creates.")
    by_address = {}
    for item in resources:
        if not isinstance(item, dict) or item.get("mode") != "managed" or item.get("type") != "cloudflare_dns_record":
            continue
        if item.get("module") is not None:
            raise SafeError("State contains an unexpected module-owned DNS resource.")
        address = "cloudflare_dns_record.{}".format(item.get("name", ""))
        instances = item.get("instances")
        if address in planned:
            if address in by_address:
                raise SafeError("State has duplicate reviewed DNS create addresses.")
            if not isinstance(instances, list) or len(instances) != 1 or not isinstance(instances[0], dict):
                raise SafeError("State has ambiguous reviewed DNS create addresses.")
            attrs = instances[0].get("attributes")
            if not isinstance(attrs, dict):
                raise SafeError("State lacks reviewed DNS create identity.")
            by_address[address] = attrs
    projected = json.loads(json.dumps(ownership))
    projected_source = json.loads(json.dumps(source))
    live = {"{}/{}".format(zone["id"], record["id"]): record for zone in snapshot["zones"] for record in zone["records"]}
    for address, expectation in planned.items():
        attrs = by_address.get(address)
        if attrs is None:
            continue
        zone_id, raw_id = attrs.get("zone_id"), attrs.get("id")
        if not isinstance(zone_id, str) or not isinstance(raw_id, str) or not raw_id:
            raise SafeError("State has an invalid reviewed DNS create identity.")
        remote_id = raw_id if raw_id.startswith(zone_id + "/") else zone_id + "/" + raw_id
        record = live.get(remote_id)
        if (zone_id != expectation.get("zone_id") or not isinstance(record, dict)
                or record.get("type") != expectation.get("expected_type") or remote_id in projected["records"]):
            raise SafeError("Created DNS state and fresh inventory do not match reviewed ownership.")
        projected["records"][remote_id] = {"disposition": "ordinary_dns", "expected_type": record["type"], "address": address}
        projected["inventory_ids"].append(remote_id)
        projected_source["import"].append({"id": remote_id, "to": address})
        del projected["planned_creates"][address]
    return projected, projected_source


def resolve_retirement_state(client, bucket, state, ownership):
    """Resolve the one-shot retirement exception against the verified current state."""
    retirement = ownership.get("retirements") if isinstance(ownership, dict) else None
    if retirement is None:
        return ownership
    if (not isinstance(retirement, dict) or set(retirement) != {"format_version", "records"}
            or retirement.get("format_version") != 1 or not isinstance(retirement.get("records"), dict)
            or not retirement["records"] or not state.get("exists")):
        raise SafeError("Approved DNS retirement state or manifest is invalid.")
    targets = retirement["records"]
    if (not isinstance(ownership.get("records"), dict)
            or not isinstance(ownership.get("inventory_ids"), list)
            or not set(targets).issubset(set(ownership["records"]))
            or not set(targets).issubset(set(ownership["inventory_ids"]))):
        raise SafeError("Approved DNS retirement identities are missing from the reviewed inventory.")
    try:
        raw = read_state_bytes(client, bucket, state)
        document = json.loads(raw.decode("utf-8"))
        resources = document["resources"]
        if not isinstance(resources, list):
            raise ValueError("invalid resources")
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError, AttributeError):
        raise SafeError("R2 state cannot resolve the reviewed DNS retirements.")
    by_address = {}
    by_remote_id = {}
    for item in resources:
        if not isinstance(item, dict) or item.get("mode") != "managed" or item.get("type") != "cloudflare_dns_record":
            continue
        if item.get("module") is not None:
            raise SafeError("State contains an unexpected module-owned DNS resource.")
        address = "cloudflare_dns_record.{}".format(item.get("name", ""))
        instances = item.get("instances")
        if not isinstance(instances, list) or len(instances) != 1 or not isinstance(instances[0], dict):
            raise SafeError("State contains an ambiguous managed DNS resource.")
        attrs = instances[0].get("attributes")
        if not isinstance(attrs, dict):
            raise SafeError("State lacks a managed DNS resource identity.")
        zone_id, record_id = attrs.get("zone_id"), attrs.get("id")
        if isinstance(zone_id, str) and isinstance(record_id, str) and record_id:
            remote_id = record_id if record_id.startswith(zone_id + "/") else zone_id + "/" + record_id
            if remote_id in by_remote_id:
                raise SafeError("State duplicates a reviewed DNS record identity.")
            by_remote_id[remote_id] = address
        if address in by_address:
            raise SafeError("State duplicates a managed DNS resource address.")
        by_address[address] = attrs
    pending = set()
    for remote_id, expected in targets.items():
        if (not isinstance(remote_id, str) or not isinstance(expected, dict)
                or set(expected) != {"address", "before", "provider_before"}
                or not isinstance(expected.get("address"), str)
                or not isinstance(expected.get("before"), dict)
                or not isinstance(expected.get("provider_before"), dict)):
            raise SafeError("Approved DNS retirement identity is malformed.")
        address = expected["address"]
        attrs = by_address.get(address)
        if attrs is None:
            if remote_id in by_remote_id:
                raise SafeError("State contains a retirement record at an unreviewed address.")
            continue
        zone_id, record_id = remote_id.split("/", 1)
        state_id = attrs.get("id")
        normalized_id = state_id if isinstance(state_id, str) and state_id.startswith(zone_id + "/") else "{}/{}".format(zone_id, state_id)
        if normalized_id != remote_id or attrs.get("zone_id") != zone_id:
            raise SafeError("State retirement identity differs from its reviewed address and record ID.")
        before = expected["provider_before"]
        if any(key not in attrs or
               ((attrs[key].rpartition("/")[2] if key == "id" and isinstance(attrs[key], str)
                 and attrs[key].startswith(zone_id + "/") else attrs[key]) != value)
               for key, value in before.items()):
            raise SafeError("State retirement before-values differ from the reviewed record.")
        pending.add(remote_id)
    if pending and pending != set(targets):
        raise SafeError("State contains only part of the exact reviewed DNS retirement set.")
    projected = json.loads(json.dumps(ownership))
    if not pending:
        projected["retirement_status"] = "completed"
        for remote_id in targets:
            projected["records"].pop(remote_id, None)
        projected["inventory_ids"] = [record_id for record_id in projected["inventory_ids"] if record_id not in targets]
    return projected


def unseal_source(identity, bundle=None):
    """Decrypt the sealed source into the private workspace; refuse to continue if the public tree leaks it."""
    bundle = ROOT / sealed_source.BUNDLE if bundle is None else bundle
    documents = sealed_source.unseal(identity, SOURCE_DIR, bundle, replace=True)
    leak_check.require_clean(documents, ROOT, sealed_source.BUNDLE)


def read_inputs(mode, client=None, bucket=None, state=None):
    try:
        snapshot = collect_inventory(os.environ.get("CF_INVENTORY_READ_TOKEN") or os.environ["CLOUDFLARE_API_TOKEN"])
        scope = json.loads(SCOPE.read_text(encoding="utf-8"))
        ownership = json.loads(OWNERSHIP.read_text(encoding="utf-8"))
        source = json.loads(SOURCE.read_text(encoding="utf-8"))
    except (KeyError, OSError, json.JSONDecodeError):
        raise SafeError("Complete reviewed DNS source, ownership scope, and read credentials are required.")
    if mode == "normal" and ownership.get("retirements") is not None and (client is None or state is None):
        raise SafeError("Approved DNS retirements require verified production state.")
    if mode == "normal" and client is not None:
        ownership, source = resolve_created_records(client, bucket, state, snapshot, ownership, source)
        ownership = resolve_retirement_state(client, bucket, state, ownership)
    zone_result = validate_scope(snapshot, scope)
    if scope.get("account_id") != os.environ.get("R2_ACCOUNT_ID"):
        raise SafeError("R2 state account differs from the reviewed Cloudflare account scope.")
    record_result = validate_record_ownership(snapshot, scope, ownership)
    config_result = validate_config(source, ownership)
    if mode == "import-only" and not config_result["import_ids"]:
        raise SafeError("Import-only plan has no explicit imported IDs.")
    return snapshot, scope, ownership, source, zone_result, record_result, config_result


def work_root(mode, source, ownership):
    _ensure_private_dir(PRIVATE)
    work = PRIVATE / "work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(mode=0o700)
    for name in ("versions.tf", "backend.tf", ".terraform.lock.hcl"):
        shutil.copy2(ROOT / name, work / name)
    generated = work / "dns_records.tf.json"
    prepared = dict(source)
    if mode == "normal":
        prepared.pop("import", None)
    _atomic_private_write(generated, json.dumps(prepared, indent=2, sort_keys=True) + "\n")
    return work


def backend_config():
    account = os.environ.get("R2_ACCOUNT_ID", "")
    bucket, key = settings.state_bucket(), settings.state_key()
    if not re.fullmatch(r"[0-9a-f]{32}", account):
        raise SafeError("Approved Cloudflare R2 state target is missing or unexpected.")
    endpoint = "https://{}.r2.cloudflarestorage.com".format(account)
    config = {"bucket": bucket, "key": key, "region": "auto",
              "endpoints": {"s3": endpoint}, "use_lockfile": True,
              "skip_credentials_validation": True, "skip_region_validation": True,
              "skip_requesting_account_id": True, "skip_metadata_api_check": True,
              "force_path_style": True}
    identity = {"endpoint": endpoint, "bucket": bucket, "key": key, "region": "auto"}
    return config, identity


def pipeline_sha256(root=None):
    """Digest of everything that decides what a plan does: scripts, workflows and the pinned OpenTofu root."""
    root = ROOT if root is None else Path(root)
    entries = [(path.relative_to(root).as_posix(), sha_file(path))
               for directory in PIPELINE_DIRECTORIES for path in sorted((root / directory).rglob("*"))
               if path.is_file() and "__pycache__" not in path.parts]
    entries.extend((name, sha_file(root / name)) for name in PIPELINE_FILES if (root / name).is_file())
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def changes_digest(plan):
    """Digest of what a plan would do, so a preview and a later plan compare equal only if they do the same."""
    rows = []
    for item in plan.get("resource_changes") or []:
        change = item.get("change") if isinstance(item, dict) else None
        if not isinstance(change, dict):
            raise SafeError("Plan contains a malformed resource change.")
        importing = change.get("importing")
        # Before-values are included on purpose: the same target reached from a different live value is a
        # different change, and it means DNS moved after the preview.
        rows.append(json.dumps([item.get("address"), change.get("actions"), change.get("before"),
                                change.get("after"), change.get("after_unknown"),
                                importing.get("id") if isinstance(importing, dict) else None],
                               sort_keys=True, separators=(",", ":")))
    return hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest()


def summarize(plan):
    """Totals by action only: nothing here names a zone, a record or a value."""
    counts = {"create": 0, "update": 0, "delete": 0, "unchanged": 0}
    for item in plan.get("resource_changes") or []:
        actions = item.get("change", {}).get("actions")
        single = isinstance(actions, list) and len(actions) == 1 and isinstance(actions[0], str)
        key = "unchanged" if actions == ["no-op"] else actions[0] if single else None
        if key not in counts:
            raise SafeError("Plan contains an action that cannot be summarized.")
        counts[key] += 1
    return counts


def publish(counts, plan_sha, label):
    """Hand the job its outputs and a public summary that contains counts and a digest, never DNS data."""
    changed = any(counts[action] for action in ("create", "update", "delete"))
    line = "{}: {} to create, {} to update, {} to delete, {} unchanged. Plan SHA-256 {}.".format(
        label, counts["create"], counts["update"], counts["delete"], counts["unchanged"], plan_sha)
    for variable, text in (("GITHUB_OUTPUT", "plan_sha256={}\nchanges={}\n".format(plan_sha, "true" if changed else "false")),
                           ("GITHUB_STEP_SUMMARY", line + "\n")):
        if os.environ.get(variable):
            with open(os.environ[variable], "a", encoding="utf-8") as out:
                out.write(text)
    print(line)
    return changed


def run_plan(mode, event="workflow_dispatch", bundle=None):
    """Plan from the sealed source. `preview` plans a pull request's bundle without taking the state lock."""
    # Remove the age identity before anything can start a child process that would inherit it.
    identity = os.environ.pop("DNS_AGE_IDENTITY", "")
    context = dict(os.environ)
    verify_trigger(context, event, mode)
    if context.get("TF_WORKSPACE") != "default":
        raise SafeError("Only the default OpenTofu workspace is approved.")
    if (mode == "preview") != (event == "pull_request_target") or (event == "push" and mode != "normal"):
        raise SafeError("Plan mode does not match its trigger.")
    pull = pr_source.pull_request(os.environ) if mode == "preview" else None
    if event == "push":
        require_no_uncertain_deploy(os.environ["GITHUB_TOKEN"])
    bundle = ROOT / sealed_source.BUNDLE if bundle is None else Path(bundle)
    unseal_source(identity, bundle)
    tofu_mode = "normal" if mode == "preview" else mode
    client, bucket = r2_client()
    before = state_identity(client, bucket, allow_missing=(mode == "import-only"))
    snapshot, scope, ownership, source, zones, records, config = read_inputs(tofu_mode, client, bucket, before)
    if mode == "import-only" and before["exists"]:
        raise SafeError("Import-only bootstrap requires an empty R2 state; reconcile partial prior imports first.")
    work = work_root(tofu_mode, source, ownership)
    recipient = settings.age_recipient()
    workflow = get_json("/repos/{}/actions/workflows/{}".format(settings.repository(), WORKFLOWS[event]),
                        os.environ["GITHUB_TOKEN"])
    if not isinstance(workflow.get("id"), int):
        raise SafeError("GitHub plan workflow identity cannot be verified.")
    os.environ["GITHUB_WORKFLOW_ID"] = str(workflow["id"])
    backend_args, backend = backend_config()
    backend_file = PRIVATE / "backend-config.json"
    _atomic_private_write(backend_file, json.dumps(backend_args, sort_keys=True) + "\n")
    private_run([TOFU, "init", "-input=false", "-lockfile=readonly", "-backend-config=" + str(backend_file)], work, PRIVATE / "init.log")
    check_backend(str(work / ".terraform" / "terraform.tfstate"), os.environ)
    if mode == "import-only":
        plan_state = state_identity(client, bucket, allow_missing=True)
        require_same_state(before, plan_state)
    else:
        plan_state = state_identity(client, bucket)
        require_same_state(before, plan_state)
    plan_file = PRIVATE / PLAN_PATH
    # A preview only reads: its credentials cannot write the lock object, and it must never hold up a deploy.
    locking = "-lock=false" if mode == "preview" else "-lock-timeout=5m"
    private_run([TOFU, "plan", "-input=false", locking, "-out=" + str(plan_file)], work, PRIVATE / "plan.log")
    json_path = PRIVATE / "plan.json"
    private_run([TOFU, "show", "-json", str(plan_file)], work, PRIVATE / "show.log", env={**os.environ, "TOFU_LOG": "ERROR"})
    # Terraform/OpenTofu JSON is emitted to stdout, kept only in the private runner directory.
    with open(PRIVATE / "show.log", "r", encoding="utf-8") as stream:
        plan_json = stream.read()
    try:
        plan_value = json.loads(plan_json)
        enforce_plan_policy(tofu_mode, plan_value, source, ownership, config)
    except (json.JSONDecodeError, PolicyError):
        raise SafeError("Saved plan failed the strict DNS-only policy; private details are suppressed.")
    _atomic_private_write(json_path, json.dumps(plan_value, sort_keys=True) + "\n")
    require_same_state(plan_state, state_identity(client, bucket, allow_missing=(mode == "import-only")))
    manifest = make_manifest(mode, plan_file, backend, plan_state, inventory_fingerprint(snapshot), scope, ownership,
                             work, event, bundle, plan_value, pull)
    counts = summarize(plan_value)
    if event == "push" and any(counts[action] for action in ("create", "update", "delete")):
        require_preview_evidence(identity, manifest, os.environ["GITHUB_TOKEN"])
    del identity
    _atomic_private_write(PRIVATE / MANIFEST_PATH, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    try:
        for name in (PLAN_PATH, MANIFEST_PATH):
            encrypt_file(PRIVATE / name, PRIVATE / (name.name + ENCRYPTED_SUFFIX), recipient)
    except CryptoError as exc:
        raise SafeError(str(exc))
    publish(counts, manifest["plan_sha256"], "Preview" if mode == "preview" else "Plan ({})".format(mode))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write("bundle_sha256={}\n".format(manifest["bundle_sha256"]))


def make_manifest(mode, plan_path, backend, state, live_sha, scope, ownership, work, event, bundle, plan_value,
                  pull=None):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    source_sha = os.environ.get("GITHUB_SHA", "")
    if len(source_sha) != 40 or any(c not in "0123456789abcdef" for c in source_sha):
        raise SafeError("GitHub source commit identity is invalid.")
    owner = settings.owner_login()
    return {"format_version": 1, "repository_id": settings.repository_id(),
            "workflow_id": int(os.environ["GITHUB_WORKFLOW_ID"]),
            "workflow_path": ".github/workflows/" + WORKFLOWS[event], "run_id": int(os.environ["GITHUB_RUN_ID"]),
            "event": event, "actor": owner, "triggering_actor": owner,
            "ref": "refs/heads/main", "source_sha": source_sha, "run_attempt": 1, "mode": mode,
            "created_at": now.isoformat().replace("+00:00", "Z"),
            "expires_at": (now + timedelta(hours=24)).isoformat().replace("+00:00", "Z"),
            "tofu_version": "1.13.2", "lockfile_sha256": sha_file(work / ".terraform.lock.hcl"),
            "policy_sha256": sha_file(ROOT / "scripts" / "plan_policy.py"),
            "scope_sha256": hashlib.sha256(json.dumps({"scope": scope, "ownership": ownership}, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "live_inventory_sha256": live_sha, "backend": backend, "state": state,
            "bootstrap_absent_before_init": True if mode == "import-only" else None,
            "plan_sha256": sha_file(plan_path), "bundle_sha256": sha_file(bundle),
            "pipeline_sha256": pipeline_sha256(), "changes_sha256": changes_digest(plan_value),
            "pull_request": None if pull is None else {"number": int(pull["number"]), "head_sha": pull["head"]}}


def require_no_uncertain_deploy(token):
    """Stop automatic deploys after an apply that started and did not finish, until the owner says to resume.

    Such a run may have changed DNS without recording it in state. Walking back through deploy history:
    a deploy that planned and succeeded settles everything before it; a run in which nothing ran, or whose
    apply provably never started, is passed over; the first run with an unsettled apply stops this one.
    Anything that cannot be read, or cannot be proven harmless, counts as unsettled.
    """
    repository, resume = settings.repository(), os.environ.get("DNS_DEPLOY_RESUME_AFTER", "")
    for page in range(1, 11):
        listing = get_json("/repos/{}/actions/workflows/{}/runs?branch=main&event=push&per_page=100&page={}".format(
            repository, WORKFLOWS["push"], page), token)
        rows = listing.get("workflow_runs") if isinstance(listing, dict) else None
        if not isinstance(rows, list):
            raise SafeError("Deploy history could not be read.")
        for run in rows:
            if not isinstance(run, dict) or not isinstance(run.get("id"), int):
                raise SafeError("Deploy history could not be read.")
            if str(run["id"]) == os.environ.get("GITHUB_RUN_ID") or run.get("status") != "completed":
                continue
            if resume == str(run["id"]):
                return  # the owner has vouched for everything up to and including this run
            if run.get("conclusion") == "skipped" and run.get("run_attempt") == 1:
                continue  # nothing ran, and there is no earlier attempt it could be hiding
            jobs = deploy_jobs(run["id"], token)
            unsettled = any(job["conclusion"] not in ("success", "skipped") and job["steps"].get(MARKER_STEP) != "success"
                            for job in jobs if job["name"] == "apply")
            if unsettled:
                raise SafeError("Deploy run {0} started applying and did not finish, so DNS and state may disagree. "
                                "Nothing was planned. Reconcile them, then set DNS_DEPLOY_RESUME_AFTER={0}.".format(run["id"]))
            if run.get("conclusion") == "success" and any(job["steps"].get(PLAN_STEP) == "success" for job in jobs):
                return
        if len(rows) < 100:
            return
    if resume != "history":
        raise SafeError("No clean deploy was found in the last 1000 deploy runs. Confirm DNS and state agree, "
                        "then set DNS_DEPLOY_RESUME_AFTER=history.")


def deploy_jobs(run_id, token):
    """Every job of every attempt of a deploy run, with its steps' conclusions by name; or fail closed.

    All attempts are read because a re-run replaces the latest jobs and would otherwise hide an apply that
    failed in the first attempt.
    """
    rows, total = [], None
    for page in range(1, 11):
        answer = get_json("/repos/{}/actions/runs/{}/jobs?filter=all&per_page=100&page={}".format(
            settings.repository(), run_id, page), token)
        batch = answer.get("jobs") if isinstance(answer, dict) else None
        count = answer.get("total_count") if isinstance(answer, dict) else None
        if (not isinstance(batch, list) or not isinstance(count, int) or isinstance(count, bool)
                or (total is not None and count != total)):
            raise SafeError("Deploy history could not be read.")
        total = count
        rows.extend(batch)
        if len(batch) < 100 or len(rows) >= total:
            break
    identifiers = [job.get("id") if isinstance(job, dict) else None for job in rows]
    if (total != len(rows) or not all(isinstance(item, int) and not isinstance(item, bool) for item in identifiers)
            or len(set(identifiers)) != len(rows)):
        raise SafeError("Deploy history could not be read.")
    jobs = []
    for job in rows:
        steps = job.get("steps", []) if isinstance(job, dict) else None
        if (not isinstance(steps, list) or not isinstance(job.get("name"), str) or "conclusion" not in job
                or not all(isinstance(step, dict) and isinstance(step.get("name"), str) for step in steps)):
            raise SafeError("Deploy history could not be read.")
        jobs.append({"name": job["name"], "conclusion": job["conclusion"],
                     "steps": {step["name"]: step.get("conclusion") for step in steps}})
    return jobs


def require_preview_evidence(identity, manifest, token):
    """A push may change DNS only if the owner's pull request was previewed for exactly these changes.

    The preview ran `main`'s code on the pull request's bundle. Its manifest must match this plan's source,
    pipeline, policy, provider lock, backend and normalized changes, so merging approves what was previewed.
    """
    repository = settings.repository()
    workflow = get_json("/repos/{}/actions/workflows/{}".format(repository, WORKFLOWS["pull_request_target"]), token)
    workflow_id = workflow.get("id") if isinstance(workflow, dict) else None
    name = "dns-preview-" + manifest["bundle_sha256"]
    if not isinstance(workflow_id, int):
        raise SafeError("Preview evidence could not be looked up.")
    rejections, lookups = [], []
    for run, artifact in preview_candidates(name, token, lookups):
        check = "run"
        try:
            run_id = run["id"]
            verify_run(run, run_id, None, workflow_id, event="pull_request_target")
            check = "artifact"
            verify_artifact_metadata(artifact, artifact["id"], run_id, name)
            _plan, cipher = extract_private_payload(download_archive(artifact["id"], token), artifact.get("digest"))
            check = "decryption"
            encrypted = PRIVATE / "preview-manifest.json.age"
            _atomic_private_write(encrypted, cipher)
            evidence = parse_manifest(decrypt_file(encrypted, identity, MAX_MANIFEST_BYTES))
            check = "evidence"
            pull = validate_preview_evidence(evidence, {**manifest, "workflow_id": workflow_id, "run_id": run_id})
            check = "merge"
            require_merged(pull, manifest["source_sha"], token)
            return
        except (ArtifactError, CryptoError, SafeError) as exc:
            # These messages are fixed strings written for logs; none carries a response body or a DNS value.
            rejections.append("{} check: {}".format(check, exc))
        except (KeyError, TypeError, AttributeError):
            rejections.append("{} check: malformed data".format(check))
    reasons = sorted(set(rejections + lookups))
    detail = ("No preview of this exact bundle was found." if not reasons else
              "{} candidate(s) rejected, {} artifact lookup(s) failed: {}".format(
                  len(rejections), len(lookups), " | ".join(reasons[:3])))
    raise SafeError("No successful preview covers this exact DNS source, pipeline and set of changes. "
                    "Nothing was applied; use the manual plan and apply workflows, or open a new pull request. "
                    + detail)


def preview_candidates(name, token, failures=None):
    """(run, artifact) pairs: artifacts with the preview's name, found through the owner's recent preview runs.

    Anyone can derive the name from the public bundle, and a fork's pull-request workflow can upload any
    number of artifacts under it. So artifacts are never searched by name across the repository: only the
    runs of the preview workflow that the owner triggered are asked for theirs. Evidence older than the
    artifact retention plus the longest approval wait cannot exist, which bounds the search.
    """
    repository, owner = settings.repository(), settings.owner_login()
    # Retention starts when the artifact is uploaded, which can be long after the run was created if the
    # run waited for an environment approval (GitHub allows up to 30 days).
    since = (datetime.now(timezone.utc) - timedelta(days=PREVIEW_RETENTION_DAYS + 31)).strftime("%Y-%m-%d")
    for page in range(1, 11):
        listing = get_json("/repos/{}/actions/workflows/{}/runs?event=pull_request_target&actor={}&status=success"
                           "&created=%3E%3D{}&per_page=100&page={}".format(
                               repository, WORKFLOWS["pull_request_target"], owner, since, page), token)
        runs = listing.get("workflow_runs") if isinstance(listing, dict) else None
        if not isinstance(runs, list):
            raise SafeError("Preview evidence could not be looked up.")
        for run in runs:
            if not isinstance(run, dict) or not isinstance(run.get("id"), int):
                continue
            try:
                found = get_json("/repos/{}/actions/runs/{}/artifacts?name={}&per_page=100".format(
                    repository, run["id"], name), token)
            except ArtifactError as exc:
                # One unreadable run must not hide a valid preview in another, but it is reported if none passes.
                if failures is not None:
                    failures.append("artifact lookup: {}".format(exc))
                continue
            artifacts = found.get("artifacts") if isinstance(found, dict) else None
            for artifact in artifacts if isinstance(artifacts, list) else []:
                if isinstance(artifact, dict):
                    yield run, artifact
        if len(runs) < 100:
            return


def require_merged(pull, source_sha, token):
    """The previewed pull request must be the owner's, merged into main, and part of the commit being deployed."""
    repository = settings.repository()
    found = get_json("/repos/{}/pulls/{}".format(repository, pull["number"]), token)
    merge_sha = found.get("merge_commit_sha") if isinstance(found, dict) else None
    if (not isinstance(found, dict) or found.get("merged") is not True
            or found.get("head", {}).get("sha") != pull["head_sha"]
            or (found.get("head", {}).get("repo") or {}).get("id") != settings.repository_id()
            or found.get("base", {}).get("ref") != "main"
            or found.get("base", {}).get("repo", {}).get("id") != settings.repository_id()
            or found.get("user", {}).get("login") != settings.owner_login()
            or not isinstance(merge_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", merge_sha)):
        raise SafeError("The previewed pull request was not merged into main by the owner.")
    if merge_sha != source_sha:
        compared = get_json("/repos/{}/compare/{}...{}".format(repository, merge_sha, source_sha), token)
        if not isinstance(compared, dict) or compared.get("status") not in ("ahead", "identical"):
            raise SafeError("The previewed pull request's merge is not part of the commit being deployed.")


def run_apply(mode):
    """Apply a plan the owner approved by dispatch: exact run, artifact, commit, digest and typed confirmation."""
    # Remove the age identity before anything can start a child process that would inherit it.
    identity = os.environ.pop("DNS_AGE_IDENTITY", "")
    verify_dispatch(os.environ, mode)
    if os.environ.get("TF_WORKSPACE") != "default":
        raise SafeError("Only the default OpenTofu workspace is approved.")
    required = ("PLAN_RUN_ID", "PLAN_ARTIFACT_ID", "PLAN_SOURCE_SHA", "PLAN_SHA256", "PLAN_CONFIRMATION", "GITHUB_TOKEN")
    if any(not os.environ.get(key) for key in required):
        raise SafeError("Exact approved plan identifiers and typed confirmation are required.")
    run_id, artifact_id = os.environ["PLAN_RUN_ID"], os.environ["PLAN_ARTIFACT_ID"]
    plan_sha, source_sha = os.environ["PLAN_SHA256"], os.environ["PLAN_SOURCE_SHA"]
    if (not re.fullmatch(r"[1-9][0-9]*", run_id) or not re.fullmatch(r"[1-9][0-9]*", artifact_id)
            or not re.fullmatch(r"[0-9a-f]{64}", plan_sha) or not re.fullmatch(r"[0-9a-f]{40}", source_sha)):
        raise SafeError("Approved plan identifiers or digests are malformed.")
    if os.environ["PLAN_CONFIRMATION"] != "APPLY {} {}".format(plan_sha, mode):
        raise SafeError("Typed confirmation does not bind the requested plan digest and mode.")
    token = os.environ["GITHUB_TOKEN"]
    workflow_id = workflow_identity(WORKFLOWS["workflow_dispatch"], token)
    apply_workflow_id = workflow_identity("dns-apply.yml", token)
    require_main_at(source_sha, token)
    marker = "dns-apply|plan_run={}|artifact_id={}|plan_sha={}|mode={}".format(run_id, artifact_id, plan_sha, mode)
    if os.environ.get("GITHUB_RUN_NAME") != marker:
        raise SafeError("Apply run name does not bind the exact approved plan identity.")
    require_own_run("workflow_dispatch", source_sha, apply_workflow_id, token, marker)
    if mode == "normal" and not os.environ.get("DNS_APPLY_CLOUDFLARE_WRITE_TOKEN"):
        raise SafeError("Normal apply requires the dedicated DNS write credential.")
    artifact_name = "dns-plan-{}".format(run_id)
    archive, zip_digest, _run = fetch_approved_plan(run_id, artifact_id, artifact_name, workflow_id, source_sha, token)
    plan_bytes, manifest = decrypt_payload(*extract_private_payload(archive, zip_digest), identity)
    unseal_source(identity)
    del identity
    verify_not_previously_applied(run_id, artifact_id, plan_sha, mode, os.environ["GITHUB_RUN_ID"],
                                  apply_workflow_id, token, manifest.get("created_at", ""))
    apply_verified_plan(mode, "workflow_dispatch", plan_bytes, manifest, plan_sha, source_sha, run_id, workflow_id)


def run_deploy_apply():
    """Apply the plan this same push-triggered run produced a moment ago, once.

    Nothing is typed: merging the pull request is the approval, and the plan job has already required a
    matching preview. A re-run is a second attempt and is refused, so a plan can never be applied twice.
    """
    mode = "normal"
    identity = os.environ.pop("DNS_AGE_IDENTITY", "")
    verify_trigger(os.environ, "push", mode)
    if os.environ.get("TF_WORKSPACE") != "default":
        raise SafeError("Only the default OpenTofu workspace is approved.")
    required = ("PLAN_ARTIFACT_ID", "PLAN_SHA256", "GITHUB_RUN_ID", "GITHUB_SHA", "GITHUB_TOKEN")
    if any(not os.environ.get(key) for key in required):
        raise SafeError("The plan job did not hand over an exact plan.")
    run_id, artifact_id = os.environ["GITHUB_RUN_ID"], os.environ["PLAN_ARTIFACT_ID"]
    plan_sha, source_sha = os.environ["PLAN_SHA256"], os.environ["GITHUB_SHA"]
    if (not re.fullmatch(r"[1-9][0-9]*", run_id) or not re.fullmatch(r"[1-9][0-9]*", artifact_id)
            or not re.fullmatch(r"[0-9a-f]{64}", plan_sha) or not re.fullmatch(r"[0-9a-f]{40}", source_sha)):
        raise SafeError("Plan identifiers or digests are malformed.")
    token = os.environ["GITHUB_TOKEN"]
    workflow_id = workflow_identity(WORKFLOWS["push"], token)
    require_main_at(source_sha, token)
    require_own_run("push", source_sha, workflow_id, token)
    if not os.environ.get("DNS_APPLY_CLOUDFLARE_WRITE_TOKEN"):
        raise SafeError("Normal apply requires the dedicated DNS write credential.")
    repository = settings.repository()
    repo = get_json("/repos/{}".format(repository), token)
    if not isinstance(repo, dict) or repo.get("id") != settings.repository_id():
        raise SafeError("GitHub repository identity is not verified.")
    artifact = get_json("/repos/{}/actions/artifacts/{}".format(repository, artifact_id), token)
    verify_artifact_metadata(artifact, artifact_id, run_id, "dns-plan-{}".format(run_id))
    archive = download_archive(artifact_id, token)
    plan_bytes, manifest = decrypt_payload(*extract_private_payload(archive, artifact.get("digest")), identity)
    unseal_source(identity)
    del identity
    apply_verified_plan(mode, "push", plan_bytes, manifest, plan_sha, source_sha, run_id, workflow_id)


def workflow_identity(filename, token):
    workflow = get_json("/repos/{}/actions/workflows/{}".format(settings.repository(), filename), token)
    if not isinstance(workflow, dict) or not isinstance(workflow.get("id"), int):
        raise SafeError("GitHub workflow identity cannot be verified.")
    return workflow["id"]


def require_main_at(source_sha, token):
    current_ref = get_json("/repos/{}/git/ref/heads/main".format(settings.repository()), token)
    current_sha = current_ref.get("object", {}).get("sha") if isinstance(current_ref, dict) else None
    if current_sha != source_sha:
        raise SafeError("Main has advanced since the saved plan; create a new plan.")


def require_own_run(event, source_sha, workflow_id, token, display_title=None):
    """The run executing this job must itself be a first-attempt owner run of the expected workflow."""
    run = get_json("/repos/{}/actions/runs/{}".format(settings.repository(), os.environ["GITHUB_RUN_ID"]), token)
    try:
        verify_run(run, os.environ["GITHUB_RUN_ID"], source_sha, workflow_id, event=event, finished=False)
    except ArtifactError:
        raise SafeError("Apply run metadata does not bind the approved saved plan.")
    if display_title is not None and run.get("display_title") != display_title:
        raise SafeError("Apply run metadata does not bind the approved saved plan.")


def apply_verified_plan(mode, event, plan_bytes, manifest, plan_sha, source_sha, run_id, workflow_id):
    """Everything between an authenticated plan and `tofu apply`: freshness, bindings, policy, snapshots."""
    if hashlib.sha256(plan_bytes).hexdigest() != plan_sha:
        raise SafeError("Downloaded plan binary does not match the owner-approved digest.")
    client, bucket = r2_client()
    current_state = state_identity(client, bucket, allow_missing=(mode == "import-only"))
    if mode == "import-only" and current_state["exists"]:
        raise SafeError("Import-only state appeared after plan; reconcile before retrying.")
    snapshot, scope, ownership, source, _zones, _records, config = read_inputs(mode, client, bucket, current_state)
    expected_backend = backend_config()[1]
    current_live = inventory_fingerprint(snapshot)
    expected = {"workflow_id": workflow_id, "workflow_path": ".github/workflows/" + WORKFLOWS[event],
                "event": event, "run_id": int(run_id), "source_sha": source_sha, "mode": mode,
                "live_inventory_sha256": current_live, "backend": expected_backend,
                "state": current_state, "lockfile_sha256": sha_file(ROOT / ".terraform.lock.hcl"),
                "bootstrap_absent_before_init": True if mode == "import-only" else None,
                "policy_sha256": sha_file(ROOT / "scripts" / "plan_policy.py"),
                "scope_sha256": hashlib.sha256(json.dumps({"scope": scope, "ownership": ownership}, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                "bundle_sha256": sha_file(ROOT / sealed_source.BUNDLE), "pipeline_sha256": pipeline_sha256()}
    validate_manifest(manifest, plan_bytes, expected)
    work = work_root(mode, source, ownership)
    backend_args, _ = backend_config()
    backend_file = PRIVATE / "backend-config.json"
    _atomic_private_write(backend_file, json.dumps(backend_args, sort_keys=True) + "\n")
    private_run([TOFU, "init", "-input=false", "-lockfile=readonly", "-backend-config=" + str(backend_file)], work, PRIVATE / "init.log")
    check_backend(str(work / ".terraform" / "terraform.tfstate"), os.environ)
    plan_file = PRIVATE / PLAN_PATH
    _atomic_private_write(plan_file, plan_bytes)
    policy_file = PRIVATE / "apply-policy.json"
    private_run([TOFU, "show", "-json", str(plan_file)], work, policy_file)
    try:
        plan_value = json.loads(policy_file.read_text(encoding="utf-8"))
        enforce_plan_policy(mode, plan_value, source, ownership, config)
    except (json.JSONDecodeError, PolicyError):
        raise SafeError("Downloaded saved plan failed the strict DNS policy.")
    if changes_digest(plan_value) != manifest["changes_sha256"]:
        raise SafeError("Downloaded saved plan does not make the changes its manifest records.")
    require_same_state(current_state, state_identity(client, bucket, allow_missing=(mode == "import-only")))
    if current_state["exists"]:
        before = read_state_bytes(client, bucket, current_state)
        save_immutable_snapshot(client, bucket, current_state, before, "pre")
    final_preapply_checks(scope, ownership, manifest["live_inventory_sha256"], source_sha)
    apply_env = dict(os.environ)
    if mode == "normal":
        apply_env["CLOUDFLARE_API_TOKEN"] = apply_env.get("DNS_APPLY_CLOUDFLARE_WRITE_TOKEN", "")
    if os.environ.get("RUNNER_TEMP"):
        # From here on a failure may leave DNS changed; a later step reports that from this marker.
        Path(os.environ["RUNNER_TEMP"], APPLY_STARTED_MARKER).write_text("started\n", encoding="utf-8")
    private_run([TOFU, "apply", "-input=false", "-lock-timeout=5m", str(plan_file)], work, PRIVATE / "apply.log", env=apply_env)
    after_state = state_identity(client, bucket)
    after = read_state_bytes(client, bucket, after_state)
    save_immutable_snapshot(client, bucket, after_state, after, "post")
    print("Saved plan applied; state serial {}. Verify DNS and inventory before another plan.".format(after_state["serial"]))


def decrypt_payload(plan_cipher, manifest_cipher, identity):
    _ensure_private_dir(PRIVATE)
    plaintext = {}
    try:
        for name, cipher, limit in ((PLAN_PATH, plan_cipher, MAX_PLAN_BYTES),
                                    (MANIFEST_PATH, manifest_cipher, MAX_MANIFEST_BYTES)):
            encrypted = PRIVATE / (name.name + ENCRYPTED_SUFFIX)
            _atomic_private_write(encrypted, cipher)
            plaintext[name] = decrypt_file(encrypted, identity, limit)
    except CryptoError as exc:
        raise SafeError(str(exc))
    return plaintext[PLAN_PATH], parse_manifest(plaintext[MANIFEST_PATH])


def final_preapply_checks(scope, ownership, live_sha, source_sha):
    final_snapshot = collect_inventory(os.environ["CLOUDFLARE_API_TOKEN"])
    validate_scope(final_snapshot, scope)
    validate_record_ownership(final_snapshot, scope, ownership)
    if inventory_fingerprint(final_snapshot) != live_sha:
        raise SafeError("DNS changed before apply; create and approve a new plan.")
    final_ref = get_json("/repos/{}/git/ref/heads/main".format(settings.repository()), os.environ["GITHUB_TOKEN"])
    if not isinstance(final_ref, dict) or final_ref.get("object", {}).get("sha") != source_sha:
        raise SafeError("Main advanced before apply; create and approve a new plan.")


def enforce_plan_policy(mode, plan, source, ownership, config):
    if mode == "import-only":
        check_import_only(plan, {(item["to"], item["id"]) for item in source["import"]})
    else:
        retirements = ownership.get("retirements", {}).get("records", {})
        pending = ownership.get("retirement_status") != "completed"
        approved = retirements if pending else {}
        expected_addresses = set(config["resource_addresses"])
        if approved:
            expected_addresses.update(item["address"] for item in approved.values())
        check_normal(plan, expected_addresses, ownership.get("planned_creates", {}), approved)


def main():
    usage = ("usage: python3 -m scripts.pipeline {plan|apply} {import-only|normal}\n"
             "       python3 -m scripts.pipeline {deploy-plan|deploy-apply}\n"
             "       python3 -m scripts.pipeline preview BUNDLE")
    args = sys.argv[1:]
    try:
        if len(args) == 2 and args[0] in ("plan", "apply") and args[1] in ("import-only", "normal"):
            (run_plan if args[0] == "plan" else run_apply)(args[1])
        elif args == ["deploy-plan"]:
            run_plan("normal", "push")
        elif args == ["deploy-apply"]:
            run_deploy_apply()
        elif len(args) == 2 and args[0] == "preview":
            run_plan("preview", "pull_request_target", args[1])
        else:
            raise SystemExit(usage)
    except (SafeError, StateError, ArtifactError, BackendError, PolicyError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
