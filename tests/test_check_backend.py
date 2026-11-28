import json
import os
import tempfile
import unittest

from scripts.check_backend import BackendError, check_backend

from unittest.mock import patch as _patch

from support import BUCKET, IDENTITY, OWNER, REPOSITORY, REPOSITORY_ID

_identity = _patch.dict("os.environ", IDENTITY)


def setUpModule():
    _identity.start()


def tearDownModule():
    _identity.stop()



ENV = {"AWS_ACCESS_KEY_ID": "synthetic-key", "AWS_SECRET_ACCESS_KEY": "synthetic-secret",
       "R2_ACCOUNT_ID": "account-123", "R2_STATE_BUCKET": BUCKET,
       "R2_STATE_KEY": "dns/production.tfstate"}
CONFIG = {"endpoints": {"s3": "https://account-123.r2.cloudflarestorage.com"},
          "bucket": BUCKET, "key": "dns/production.tfstate", "region": "auto",
          "use_lockfile": True, "skip_credentials_validation": True,
          "skip_region_validation": True, "skip_requesting_account_id": True,
          "skip_metadata_api_check": True, "force_path_style": True}


def write_metadata(backend_type="s3", config=None):
    value = {"backend": {"type": backend_type, "config": CONFIG if config is None else config}}
    file = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False)
    with file:
        json.dump(value, file)
    return file.name


class BackendPreflightTests(unittest.TestCase):
    def test_accepts_exact_r2_backend_with_native_locking(self):
        path = write_metadata()
        self.addCleanup(os.unlink, path)
        check_backend(path, ENV)

    def test_rejects_missing_credentials_wrong_key_or_disabled_lock(self):
        path = write_metadata()
        self.addCleanup(os.unlink, path)
        for key in ENV:
            env = dict(ENV)
            env[key] = ""
            with self.subTest(missing=key), self.assertRaises(BackendError):
                check_backend(path, env)
        for update in ({"bucket": "other"}, {"key": "wrong.tfstate"}, {"use_lockfile": False},
                       {"endpoints": {"s3": "https://elsewhere.invalid"}}):
            config = dict(CONFIG)
            config.update(update)
            candidate = write_metadata(config=config)
            self.addCleanup(os.unlink, candidate)
            with self.subTest(update=update), self.assertRaises(BackendError):
                check_backend(candidate, ENV)

    def test_rejects_local_or_non_s3_backend(self):
        path = write_metadata("local", {})
        self.addCleanup(os.unlink, path)
        with self.assertRaises(BackendError):
            check_backend(path, ENV)


if __name__ == "__main__":
    unittest.main()
