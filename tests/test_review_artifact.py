import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import review_artifact
from scripts.age_crypto import CryptoError


class Result:
    def __init__(self, returncode, stdout):
        self.returncode = returncode
        self.stdout = stdout


def bws(value):
    return lambda command, **kwargs: Result(0, json.dumps({"id": command[3], "value": value}).encode())


class ReviewArtifactTests(unittest.TestCase):
    def run_review(self, plan, manifest, expected=None, runner=None):
        with tempfile.TemporaryDirectory() as temp:
            artifact, output = Path(temp) / "artifact", Path(temp) / "out"
            artifact.mkdir()
            (artifact / "dns.tfplan.age").write_bytes(b"P")
            (artifact / "manifest.json.age").write_bytes(b"M")
            plaintext = {"dns.tfplan.age": plan, "manifest.json.age": json.dumps(manifest).encode()}
            seen = []

            def decrypt(path, identity, limit):
                seen.append(identity)
                return plaintext[Path(path).name]

            with patch.object(review_artifact, "decrypt_file", side_effect=decrypt):
                outputs = review_artifact.review(artifact, "secret-id", output, expected, runner or bws("KEY"))
            self.assertEqual(set(seen), {"KEY"})
            self.assertEqual((output / "dns.tfplan").read_bytes(), plan)
            return outputs

    def test_plan_digest_must_match_manifest_and_run(self):
        plan = b"binary plan"
        digest = hashlib.sha256(plan).hexdigest()
        self.run_review(plan, {"plan_sha256": digest}, digest)
        with self.assertRaises(CryptoError):
            self.run_review(plan, {"plan_sha256": "0" * 64})
        with self.assertRaises(CryptoError):
            self.run_review(plan, {"plan_sha256": digest}, "f" * 64)
        with self.assertRaisesRegex(CryptoError, "expect-plan-sha"):
            self.run_review(plan, {"plan_sha256": digest})

    def test_missing_bitwarden_secret_fails_closed(self):
        for runner in (lambda *a, **k: Result(1, b""), lambda *a, **k: Result(0, b"not json"), bws("")):
            with self.subTest(), self.assertRaises(CryptoError):
                review_artifact.fetch_identity("secret-id", runner)


if __name__ == "__main__":
    unittest.main()
