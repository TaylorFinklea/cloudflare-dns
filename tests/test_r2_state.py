import hashlib
import json
import unittest
from datetime import datetime, timezone

from scripts.r2_state import StateError, require_same_state, save_immutable_snapshot, state_identity

from unittest.mock import patch as _patch

from support import BUCKET, IDENTITY, OWNER, REPOSITORY, REPOSITORY_ID

_identity = _patch.dict("os.environ", IDENTITY)


def setUpModule():
    _identity.start()


def tearDownModule():
    _identity.stop()



class Missing(Exception):
    response = {"Error": {"Code": "NoSuchKey"}}


class FakeBody:
    def __init__(self, body): self.body = body
    def read(self): return self.body


class FakeClient:
    def __init__(self, body=None): self.body = body; self.saved = []
    def get_object(self, **kwargs):
        if self.body is None: raise Missing()
        return {"Body": FakeBody(self.body), "ETag": '"etag-one"'}
    def put_object(self, **kwargs): self.saved.append(kwargs)


class R2StateTests(unittest.TestCase):
    def test_bootstrap_missing_state_is_distinct_from_normal_missing_state(self):
        client = FakeClient()
        self.assertFalse(state_identity(client, "bucket", allow_missing=True)["exists"])
        with self.assertRaises(StateError):
            state_identity(client, "bucket")

    def test_state_identity_detects_byte_and_serial_changes(self):
        raw = json.dumps({"lineage": "lineage-a", "serial": 7}).encode()
        client = FakeClient(raw)
        identity = state_identity(client, "bucket")
        self.assertEqual(identity["sha256"], hashlib.sha256(raw).hexdigest())
        require_same_state(identity, dict(identity))
        changed = dict(identity, serial=8)
        with self.assertRaises(StateError):
            require_same_state(identity, changed)

    def test_state_recovery_snapshot_is_exact_immutable_and_never_logs_body(self):
        raw = json.dumps({"lineage": "lineage-a", "serial": 7}).encode()
        identity = state_identity(FakeClient(raw), "bucket")
        client = FakeClient(raw)
        result = save_immutable_snapshot(client, "bucket", identity, raw, "pre",
                                         datetime(2026, 11, 3, tzinfo=timezone.utc))
        self.assertEqual(result["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertTrue(result["key"].startswith("history/20261103T000000Z-pre-"))
        self.assertEqual(client.saved[0]["IfNoneMatch"], "*")
        with self.assertRaises(StateError):
            save_immutable_snapshot(client, "bucket", identity, raw + b"x", "post")


if __name__ == "__main__":
    unittest.main()
