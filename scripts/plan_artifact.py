"""Fail-closed provenance and payload checks for encrypted saved-plan artifacts."""

import hashlib
import io
import json
import re
import stat
import zipfile
from datetime import datetime, timedelta, timezone

from scripts import settings


class ArtifactError(Exception):
    pass


PLAN_FILE = "dns.tfplan.age"
MANIFEST_FILE = "manifest.json.age"
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_PLAN_BYTES = 32 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024


def ciphertext_limit(plaintext_limit):
    # age adds a small header plus a 16-byte tag per 64 KiB chunk.
    return plaintext_limit + plaintext_limit // 4096 + 4096
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")


EVENTS = ("workflow_dispatch", "push", "pull_request_target")


def verify_dispatch(context, mode=None):
    verify_trigger(context, "workflow_dispatch", mode)


def verify_trigger(context, event, mode=None):
    """Require a first-attempt run that the owner started, in this repository, in the context of `main`.

    `pull_request_target` runs in the base branch's context, so its ref is `main` too; the pull request
    itself is checked separately in `scripts.pr_source`.
    """
    if event not in EVENTS:
        raise ArtifactError("Workflow trigger is not approved.")
    try:
        owner, repository_id = settings.owner_login(context), settings.repository_id(context)
    except settings.SettingsError:
        raise ArtifactError("Deployment owner and repository identity are not configured.")
    expected = {
        "GITHUB_EVENT_NAME": event,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_ACTOR": owner,
        "GITHUB_TRIGGERING_ACTOR": owner,
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_REPOSITORY_ID": str(repository_id),
    }
    if any(context.get(key) != value for key, value in expected.items()):
        raise ArtifactError("Dispatch is outside the trusted first-attempt owner/main context.")
    if mode is not None and mode not in ("import-only", "normal", "preview"):
        raise ArtifactError("Requested plan mode is unsupported.")


def verify_run(run, expected_run_id, expected_sha, workflow_id, event="workflow_dispatch", finished=True):
    """`finished=False` is for a job checking its own still-running run; `expected_sha=None` skips the commit."""
    if not isinstance(run, dict):
        raise ArtifactError("GitHub run metadata is invalid.")
    actor = run.get("actor")
    triggering_actor = run.get("triggering_actor")
    repository = run.get("repository")
    owner, repository_id = settings.owner_login(), settings.repository_id()
    if (
        str(run.get("id")) != str(expected_run_id)
        or run.get("event") != event
        or (event != "pull_request_target" and run.get("head_branch") != "main")
        or (expected_sha is not None and run.get("head_sha") != expected_sha)
        or run.get("run_attempt") != 1
        or (finished and (run.get("status") != "completed" or run.get("conclusion") != "success"))
        or str(run.get("workflow_id")) != str(workflow_id)
        or not isinstance(actor, dict) or actor.get("login") != owner
        or not isinstance(triggering_actor, dict) or triggering_actor.get("login") != owner
        or not isinstance(repository, dict) or repository.get("id") != repository_id
    ):
        raise ArtifactError("GitHub run does not match the approved successful owner dispatch.")


def verify_artifact_metadata(artifact, expected_id, expected_run_id, expected_name):
    if (
        not isinstance(artifact, dict)
        or str(artifact.get("id")) != str(expected_id)
        or artifact.get("name") != expected_name
        or artifact.get("expired") is not False
        or not isinstance(artifact.get("workflow_run"), dict)
        or str(artifact["workflow_run"].get("id")) != str(expected_run_id)
    ):
        raise ArtifactError("Artifact identity, expiry, or producing run does not match approval.")


def validate_manifest(manifest, plan_bytes, expected, now=None):
    if not isinstance(manifest, dict) or manifest.get("format_version") != 1:
        raise ArtifactError("Plan manifest format is invalid.")
    required = {
        "format_version",
        "repository_id", "workflow_id", "workflow_path", "run_id", "event", "actor",
        "triggering_actor", "ref", "source_sha", "run_attempt", "mode", "created_at",
        "expires_at", "tofu_version", "lockfile_sha256", "policy_sha256", "scope_sha256",
        "live_inventory_sha256", "backend", "state", "plan_sha256", "bootstrap_absent_before_init",
        "bundle_sha256", "pipeline_sha256", "changes_sha256", "pull_request",
    }
    if set(manifest) != required:
        raise ArtifactError("Plan manifest fields are incomplete or unexpected.")
    comparisons = {
        "repository_id": settings.repository_id(),
        "workflow_id": expected["workflow_id"],
        "workflow_path": expected["workflow_path"],
        "run_id": expected["run_id"],
        "event": expected.get("event", "workflow_dispatch"),
        "actor": settings.owner_login(),
        "triggering_actor": settings.owner_login(),
        "ref": "refs/heads/main",
        "source_sha": expected["source_sha"],
        "run_attempt": 1,
        "mode": expected["mode"],
        "tofu_version": "1.13.2",
        "live_inventory_sha256": expected["live_inventory_sha256"],
        "backend": expected["backend"],
        "state": expected["state"],
        "bootstrap_absent_before_init": expected["bootstrap_absent_before_init"],
        "lockfile_sha256": expected["lockfile_sha256"],
        "policy_sha256": expected["policy_sha256"],
        "scope_sha256": expected["scope_sha256"],
        "bundle_sha256": expected["bundle_sha256"],
        "pipeline_sha256": expected["pipeline_sha256"],
        "pull_request": None,  # only a preview carries one, and a preview is never applied
    }
    if any(manifest.get(key) != value for key, value in comparisons.items()):
        raise ArtifactError("Plan manifest is inconsistent with the verified run and dispatch.")
    for field in ("lockfile_sha256", "policy_sha256", "scope_sha256", "plan_sha256", "bundle_sha256",
                  "pipeline_sha256", "changes_sha256"):
        if not isinstance(manifest.get(field), str) or not HEX_SHA256.fullmatch(manifest[field]):
            raise ArtifactError("Plan manifest contains an invalid SHA-256 field.")
    for field in ("backend", "state"):
        if not isinstance(manifest.get(field), dict) or not manifest[field]:
            raise ArtifactError("Plan manifest lacks backend or state identity.")
    if not isinstance(plan_bytes, bytes) or hashlib.sha256(plan_bytes).hexdigest() != manifest["plan_sha256"]:
        raise ArtifactError("Saved plan bytes do not match the manifest digest.")
    try:
        created = datetime.fromisoformat(manifest["created_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(manifest["expires_at"].replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        raise ArtifactError("Plan manifest timestamps are invalid.")
    current = datetime.now(timezone.utc) if now is None else now
    if created.tzinfo is None or expires.tzinfo is None or expires <= created or expires - created > timedelta(hours=24):
        raise ArtifactError("Plan manifest validity window exceeds 24 hours or is invalid.")
    if created > current + timedelta(minutes=5) or expires <= current:
        raise ArtifactError("Saved plan is not yet valid or has expired.")


def extract_private_payload(archive_bytes, artifact_digest, max_age_seconds=86400):
    del max_age_seconds  # Manifest time checks are performed against authenticated run metadata.
    if not isinstance(archive_bytes, bytes) or len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise ArtifactError("Artifact archive is missing or exceeds the size limit.")
    actual = hashlib.sha256(archive_bytes).hexdigest()
    if not isinstance(artifact_digest, str):
        raise ArtifactError("GitHub did not provide an artifact archive digest.")
    expected = artifact_digest.removeprefix("sha256:")
    if not HEX_SHA256.fullmatch(expected) or actual != expected:
        raise ArtifactError("Artifact ZIP bytes do not match GitHub's archive digest.")
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            infos = archive.infolist()
            if len(infos) != 2 or {item.filename for item in infos} != {PLAN_FILE, MANIFEST_FILE}:
                raise ArtifactError("Artifact must contain only the encrypted saved plan and manifest.")
            if len({item.filename for item in infos}) != len(infos):
                raise ArtifactError("Artifact contains duplicate filenames.")
            payload = {}
            for item in infos:
                mode = item.external_attr >> 16
                if stat.S_ISLNK(mode) or item.is_dir() or item.file_size < 0:
                    raise ArtifactError("Artifact contains a directory, symlink, or invalid entry.")
                limit = ciphertext_limit(MAX_PLAN_BYTES if item.filename == PLAN_FILE else MAX_MANIFEST_BYTES)
                if item.file_size > limit:
                    raise ArtifactError("Artifact payload exceeds its size limit.")
                payload[item.filename] = archive.read(item)
    except (OSError, zipfile.BadZipFile, RuntimeError):
        raise ArtifactError("Artifact archive is invalid.")
    return payload[PLAN_FILE], payload[MANIFEST_FILE]


def parse_manifest(manifest_bytes):
    try:
        return json.loads(manifest_bytes.decode("utf-8"))
    except (AttributeError, UnicodeDecodeError, json.JSONDecodeError):
        raise ArtifactError("Artifact manifest is not valid UTF-8 JSON.")


def validate_preview_evidence(manifest, expected):
    """Accept a preview manifest only if it covers exactly this source, pipeline, policy and set of changes."""
    comparisons = {"format_version": 1, "repository_id": settings.repository_id(), "event": "pull_request_target",
                   "actor": settings.owner_login(), "triggering_actor": settings.owner_login(),
                   "ref": "refs/heads/main", "run_attempt": 1, "mode": "preview", "tofu_version": "1.13.2"}
    comparisons.update({field: expected[field] for field in (
        "workflow_id", "run_id", "backend", "lockfile_sha256", "policy_sha256", "scope_sha256", "bundle_sha256",
        "pipeline_sha256", "changes_sha256")})
    if not isinstance(manifest, dict) or any(manifest.get(key) != value for key, value in comparisons.items()):
        raise ArtifactError("Preview does not cover this exact source, pipeline and set of changes.")
    pull = manifest.get("pull_request")
    if (not isinstance(pull, dict) or set(pull) != {"number", "head_sha"} or isinstance(pull["number"], bool)
            or not isinstance(pull["number"], int) or pull["number"] < 1
            or not isinstance(pull["head_sha"], str) or not re.fullmatch(r"[0-9a-f]{40}", pull["head_sha"])):
        raise ArtifactError("Preview does not name the pull request it planned.")
    return pull
