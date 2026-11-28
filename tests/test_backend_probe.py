import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from scripts import backend_probe
from scripts.check_backend import check_backend

from unittest.mock import patch as _patch

from support import BUCKET, IDENTITY, OWNER, REPOSITORY, REPOSITORY_ID

_identity = _patch.dict("os.environ", IDENTITY)


def setUpModule():
    _identity.start()


def tearDownModule():
    _identity.stop()



ACCOUNT = "a" * 32
PROBE_UUID = uuid.UUID("11111111-1111-4111-8111-111111111111")
LOCK_UUID = uuid.UUID("22222222-2222-4222-8222-222222222222")
PREFIX = "probe/51-11111111-1111-4111-8111-111111111111/"


class R2Error(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code}}


class Body:
    def __init__(self, data):
        self.data = data

    def read(self):
        return self.data


class FakeR2:
    def __init__(self, collision_code="412"):
        self.objects = {}
        self.calls = []
        self.collision_code = collision_code

    def head_object(self, Bucket, Key):
        self.calls.append(("head", Bucket, Key))
        if Key not in self.objects:
            raise R2Error("404")
        return {}

    def get_object(self, Bucket, Key):
        self.calls.append(("get", Bucket, Key))
        if Key not in self.objects:
            raise R2Error("NoSuchKey")
        return {"Body": Body(self.objects[Key]), "ETag": '"synthetic-etag"'}

    def put_object(self, Bucket, Key, Body, IfNoneMatch):
        self.calls.append(("put", Bucket, Key))
        if IfNoneMatch != "*":
            raise AssertionError("Conditional create is required")
        if Key in self.objects:
            raise R2Error(self.collision_code)
        self.objects[Key] = Body
        return {}

    def delete_object(self, Bucket, Key):
        self.calls.append(("delete", Bucket, Key))
        self.objects.pop(Key, None)
        return {}


def context():
    return {**IDENTITY, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
            "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER,
            "GITHUB_RUN_ATTEMPT": "1", "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
            "GITHUB_RUN_ID": "51", "DNS_BACKEND_PROBE_ENABLED": "true",
            "AWS_ACCESS_KEY_ID": "synthetic", "AWS_SECRET_ACCESS_KEY": "synthetic",
            "R2_ACCOUNT_ID": ACCOUNT, "R2_STATE_BUCKET": BUCKET,
            "TF_WORKSPACE": "default"}


class BackendProbeTests(unittest.TestCase):
    def run_fake(self, client, tamper_lock=False, nonempty_state=False, tamper_state=False):
        commands = []

        def tofu(args, work, log_path):
            commands.append(args[0])
            if args[0] == "init":
                config = json.loads((work / "backend-config.json").read_text())
                self.assertEqual(config["key"], PREFIX + "state.tfstate")
                self.assertTrue(config["use_lockfile"])
                meta = work / ".terraform" / "terraform.tfstate"
                meta.parent.mkdir()
                meta.write_text(json.dumps({"backend": {"type": "s3", "config": config}}))
                if nonempty_state:
                    client.objects[PREFIX + "state.tfstate"] = json.dumps({
                        "version": 4, "serial": 1, "lineage": "synthetic-probe-lineage",
                        "resources": [{"type": "unexpected"}], "outputs": {}}).encode()
                return 0
            if len(commands) == 2:
                lock_key = PREFIX + "state.tfstate.tflock"
                lock = json.loads(client.objects[lock_key])
                self.assertEqual(lock["ID"], str(LOCK_UUID))
                self.assertEqual(lock["Path"], BUCKET + "/" + PREFIX + "state.tfstate")
                log_path.write_text("Error acquiring the state lock\nID: " + lock["ID"])
                if tamper_lock:
                    client.objects[lock_key] = b"foreign lock"
                return 1
            self.assertNotIn(PREFIX + "state.tfstate.tflock", client.objects)
            if tamper_state:
                client.objects[PREFIX + "state.tfstate"] = b"foreign state"
            log_path.write_text("No changes")
            return 0

        with (patch.object(backend_probe.uuid, "uuid4", side_effect=[PROBE_UUID, LOCK_UUID]),
              patch.object(backend_probe, "run_tofu", side_effect=tofu)):
            backend_probe.run_probe(context(), client)
        return commands

    def test_native_lock_contention_release_and_conditional_put_are_isolated(self):
        client = FakeR2()
        self.assertEqual(self.run_fake(client), ["init", "plan", "plan"])
        self.assertEqual(client.objects, {})
        touched = {key for _, bucket, key in client.calls}
        self.assertTrue(touched)
        self.assertTrue(all(bucket == BUCKET and key.startswith(PREFIX) for _, bucket, key in client.calls))
        self.assertFalse(any(key.startswith("dns/") or key.startswith("history/") for key in touched))
        self.assertEqual([call[0] for call in client.calls].count("delete"), 2)

    def test_changed_lock_is_never_deleted(self):
        client = FakeR2()
        with self.assertRaisesRegex(backend_probe.ProbeError, "ownership changed"):
            self.run_fake(client, tamper_lock=True)
        self.assertEqual(client.objects[PREFIX + "state.tfstate.tflock"], b"foreign lock")
        self.assertFalse(any(call[0] == "delete" and call[2].endswith(".tflock") for call in client.calls))

    def test_unexpected_init_state_is_left_for_manual_reconciliation(self):
        client = FakeR2()
        with self.assertRaisesRegex(Exception, "unexpectedly exists"):
            self.run_fake(client, nonempty_state=True)
        self.assertIn(PREFIX + "state.tfstate", client.objects)
        self.assertFalse(any(call[0] == "delete" for call in client.calls))

    def test_state_appearing_during_plan_is_never_deleted(self):
        client = FakeR2()
        with self.assertRaises(Exception):
            self.run_fake(client, tamper_state=True)
        self.assertEqual(client.objects[PREFIX + "state.tfstate"], b"foreign state")
        self.assertFalse(any(call[0] == "delete" and call[2].endswith("state.tfstate") for call in client.calls))

    def test_missing_context_or_wrong_target_fails_before_any_r2_action(self):
        for change in ({"DNS_BACKEND_PROBE_ENABLED": ""}, {"GITHUB_RUN_ID": "51/other"},
                       {"R2_STATE_BUCKET": "Not_A_Bucket"}, {"DNS_OWNER_LOGIN": ""}, {"AWS_SECRET_ACCESS_KEY": ""},
                       {"GITHUB_TRIGGERING_ACTOR": "someone-else"}, {"TF_WORKSPACE": "other"}):
            bad = dict(context(), **change)
            client = FakeR2()
            with self.subTest(change=change), self.assertRaises(Exception):
                backend_probe.run_probe(bad, client)
            self.assertEqual(client.calls, [])

    def test_non_412_repeat_put_fails_and_verified_test_object_is_cleaned(self):
        client = FakeR2(collision_code="403")
        with self.assertRaisesRegex(backend_probe.ProbeError, "not HTTP 412"):
            self.run_fake(client)
        self.assertEqual(client.objects, {})

    def test_cli_returns_safe_error_code(self):
        with patch.object(backend_probe, "run_probe", side_effect=backend_probe.ProbeError("disabled")):
            self.assertEqual(backend_probe.main(), 2)


if __name__ == "__main__":
    unittest.main()
