import hashlib
import io
import json
import unittest
import zipfile
from datetime import datetime, timezone

from scripts.plan_artifact import (
    ArtifactError, extract_private_payload, validate_manifest, validate_preview_evidence, verify_artifact_metadata,
    verify_dispatch, verify_run,
)

from unittest.mock import patch as _patch

from support import BUCKET, IDENTITY, OWNER, REPOSITORY, REPOSITORY_ID

_identity = _patch.dict("os.environ", IDENTITY)


def setUpModule():
    _identity.start()


def tearDownModule():
    _identity.stop()


class PlanArtifactTests(unittest.TestCase):
    def test_dispatch_and_origin_run_require_owner_first_attempt_main(self):
        context = {**IDENTITY, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                   "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER,
                   "GITHUB_RUN_ATTEMPT": "1", "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID)}
        verify_dispatch(context, "import-only")
        for key, value in (("GITHUB_REF", "refs/pull/7/merge"), ("GITHUB_RUN_ATTEMPT", "2"),
                           ("GITHUB_ACTOR", "untrusted")):
            altered = dict(context, **{key: value})
            with self.subTest(key=key), self.assertRaises(ArtifactError):
                verify_dispatch(altered)
        run = {"id": 21, "event": "workflow_dispatch", "head_branch": "main", "head_sha": "abc",
               "run_attempt": 1, "status": "completed", "conclusion": "success", "workflow_id": 9,
               "actor": {"login": OWNER}, "triggering_actor": {"login": OWNER},
               "repository": {"id": REPOSITORY_ID}}
        verify_run(run, 21, "abc", 9)
        with self.assertRaises(ArtifactError):
            verify_run(dict(run, conclusion="failure"), 21, "abc", 9)

    def test_artifact_must_be_exact_unexpired_and_owned_by_approved_run(self):
        valid = {"id": 33, "name": "dns-plan", "expired": False, "workflow_run": {"id": 21}}
        verify_artifact_metadata(valid, 33, 21, "dns-plan")
        for candidate in (dict(valid, expired=True), dict(valid, id=34), dict(valid, workflow_run={"id": 22})):
            with self.subTest(candidate=candidate), self.assertRaises(ArtifactError):
                verify_artifact_metadata(candidate, 33, 21, "dns-plan")

    def test_zip_digest_and_exact_payload_are_enforced(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("dns.tfplan.age", b"synthetic-encrypted-plan")
            archive.writestr("manifest.json.age", b"synthetic-encrypted-manifest")
        data = output.getvalue()
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        plan, manifest = extract_private_payload(data, digest)
        self.assertEqual(plan, b"synthetic-encrypted-plan")
        self.assertEqual(manifest, b"synthetic-encrypted-manifest")
        with self.assertRaises(ArtifactError):
            extract_private_payload(data, "sha256:" + "0" * 64)
        for extra in ("../escape", "state.tfstate"):
            malicious = io.BytesIO()
            with zipfile.ZipFile(malicious, "w") as archive:
                archive.writestr("dns.tfplan.age", b"x")
                archive.writestr("manifest.json.age", b"y")
                archive.writestr(extra, b"bad")
            payload = malicious.getvalue()
            with self.subTest(extra=extra), self.assertRaises(ArtifactError):
                extract_private_payload(payload, "sha256:" + hashlib.sha256(payload).hexdigest())

    def test_manifest_binds_binary_run_scope_policy_and_backend_identity(self):
        plan = b"synthetic"
        digest = hashlib.sha256(plan).hexdigest()
        now = datetime(2026, 11, 3, 12, tzinfo=timezone.utc)
        manifest = {"format_version": 1, "repository_id": REPOSITORY_ID, "workflow_id": 9,
                    "workflow_path": ".github/workflows/dns-plan.yml", "run_id": 21,
                    "event": "workflow_dispatch", "actor": OWNER,
                    "triggering_actor": OWNER, "ref": "refs/heads/main",
                    "source_sha": "abc", "run_attempt": 1, "mode": "import-only",
                    "created_at": "2026-11-03T12:00:00Z", "expires_at": "2026-11-04T12:00:00Z",
                    "tofu_version": "1.13.2", "lockfile_sha256": "a" * 64,
                    "policy_sha256": "b" * 64, "scope_sha256": "c" * 64, "live_inventory_sha256": "d" * 64,
                    "backend": {"bucket": "synthetic"}, "state": {"serial": 1},
                    "plan_sha256": digest, "bootstrap_absent_before_init": True,
                    "bundle_sha256": "e" * 64, "pipeline_sha256": "f" * 64, "changes_sha256": "1" * 64,
                    "pull_request": None}
        expected = {"workflow_id": 9, "workflow_path": ".github/workflows/dns-plan.yml",
                    "run_id": 21, "source_sha": "abc", "mode": "import-only",
                    "lockfile_sha256": "a" * 64, "policy_sha256": "b" * 64,
                    "scope_sha256": "c" * 64, "live_inventory_sha256": "d" * 64,
                    "backend": {"bucket": "synthetic"}, "state": {"serial": 1},
                    "bootstrap_absent_before_init": True,
                    "bundle_sha256": "e" * 64, "pipeline_sha256": "f" * 64}
        validate_manifest(manifest, plan, expected, now)
        for field, value in (("source_sha", "different"), ("bundle_sha256", "0" * 64), ("pipeline_sha256", "0" * 64),
                             ("changes_sha256", "not-a-digest"), ("event", "push"),
                             ("pull_request", {"number": 7, "head_sha": "a" * 40})):
            with self.subTest(field=field), self.assertRaises(ArtifactError):
                validate_manifest(dict(manifest, **{field: value}), plan, expected, now)
        pushed = dict(manifest, event="push", workflow_path=".github/workflows/dns-deploy.yml")
        validate_manifest(pushed, plan, dict(expected, event="push", workflow_path=".github/workflows/dns-deploy.yml"), now)
        with self.assertRaises(ArtifactError):
            validate_manifest(pushed, plan, expected, now)

        pull = {"number": 7, "head_sha": "a" * 40}
        preview = dict(manifest, event="pull_request_target", mode="preview", pull_request=pull,
                       workflow_path=".github/workflows/dns-preview.yml")
        wanted = dict(expected, bundle_sha256="e" * 64, pipeline_sha256="f" * 64, changes_sha256="1" * 64)
        self.assertEqual(validate_preview_evidence(preview, wanted), pull)
        forged = {"event": "push", "mode": "normal", "actor": "someone-else", "triggering_actor": "someone-else",
                  "tofu_version": "1.0.0", "repository_id": 1, "run_attempt": 2, "ref": "refs/heads/other",
                  "run_id": 22, "workflow_id": 10, "changes_sha256": "2" * 64, "bundle_sha256": "2" * 64,
                  "pipeline_sha256": "2" * 64, "policy_sha256": "2" * 64, "lockfile_sha256": "2" * 64,
                  "scope_sha256": "2" * 64, "backend": {"bucket": "other"}, "pull_request": None}
        for field, value in forged.items():
            with self.subTest(field=field), self.assertRaises(ArtifactError):
                validate_preview_evidence(dict(preview, **{field: value}), wanted)
        for bad in ({"number": 7}, {"number": "7", "head_sha": "a" * 40}, {"number": 0, "head_sha": "a" * 40},
                    {"number": True, "head_sha": "a" * 40}, {"number": 7, "head_sha": "HEAD"},
                    {"number": 7, "head_sha": "a" * 40, "extra": 1}):
            with self.subTest(bad=bad), self.assertRaises(ArtifactError):
                validate_preview_evidence(dict(preview, pull_request=bad), wanted)
        with self.assertRaises(ArtifactError):
            validate_preview_evidence(None, wanted)
        with self.assertRaises(ArtifactError):
            validate_manifest(dict(manifest, bootstrap_absent_before_init=None), plan, expected, now)
        with self.assertRaises(ArtifactError):
            validate_manifest(manifest, plan + b"altered", expected, now)


if __name__ == "__main__":
    unittest.main()
