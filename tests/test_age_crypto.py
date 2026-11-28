import hashlib
import io
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from scripts import age_crypto
from scripts.plan_artifact import extract_private_payload
from support import AGE_RECIPIENT


IDENTITY = "# created: synthetic\n# public key: {}\nAGE-SECRET-KEY-1{}\n".format(AGE_RECIPIENT, "Q" * 58)


class Result:
    def __init__(self, returncode=0, stdout=b""):
        self.returncode = returncode
        self.stdout = stdout


class AgeCryptoTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cipher = str(Path(temp.name) / "cipher.age")
        Path(self.cipher).write_bytes(b"synthetic ciphertext")

    def test_encrypt_passes_only_public_recipient_and_minimal_environment(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            return Result()

        age_crypto.encrypt_file("plain", "plain.age", AGE_RECIPIENT, runner=runner)
        command, kwargs = calls[0]
        self.assertEqual(command, ["age", "--encrypt", "--recipient", AGE_RECIPIENT, "--output", "plain.age", "--", "plain"])
        self.assertEqual(set(kwargs["env"]), {"PATH"})
        with self.assertRaises(age_crypto.CryptoError):
            age_crypto.encrypt_file("plain", "plain.age", AGE_RECIPIENT, runner=lambda *a, **k: Result(1))

    def test_in_memory_plaintext_reaches_age_only_on_stdin(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            return Result()

        age_crypto.encrypt_bytes(b"secret plaintext", "out.age", AGE_RECIPIENT, runner=runner)
        command, kwargs = calls[0]
        self.assertEqual(command, ["age", "--encrypt", "--recipient", AGE_RECIPIENT, "--output", "out.age"])
        self.assertEqual(kwargs["input"], b"secret plaintext")
        self.assertEqual(set(kwargs["env"]), {"PATH"})
        with self.assertRaises(age_crypto.CryptoError):
            age_crypto.encrypt_bytes(b"x", "out.age", AGE_RECIPIENT, runner=lambda *a, **k: Result(1))

    def test_identity_reaches_age_only_on_stdin(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            return Result(stdout=b"plaintext")

        self.assertEqual(age_crypto.decrypt_file(self.cipher, IDENTITY, 100, runner=runner), b"plaintext")
        command, kwargs = calls[0]
        self.assertEqual(command, ["age", "--decrypt", "--identity", "-", "--", self.cipher])
        self.assertNotIn("AGE-SECRET-KEY", " ".join(command))
        self.assertEqual(kwargs["input"], ("AGE-SECRET-KEY-1" + "Q" * 58 + "\n").encode())
        self.assertEqual(set(kwargs["env"]), {"PATH"})

    def test_bad_identity_output_or_size_fails_closed(self):
        ok = lambda *a, **k: Result(stdout=b"x" * 10)
        for identity in ("", "not-a-key", IDENTITY + IDENTITY.splitlines()[-1] + "\n"):
            with self.subTest(identity=identity[:12]), self.assertRaises(age_crypto.CryptoError):
                age_crypto.decrypt_file(self.cipher, identity, 100, runner=ok)
        with self.assertRaises(age_crypto.CryptoError):
            age_crypto.decrypt_file(self.cipher, IDENTITY, 100, runner=lambda *a, **k: Result(1))
        with self.assertRaises(age_crypto.CryptoError):
            age_crypto.decrypt_file(self.cipher, IDENTITY, 9, runner=ok)

    def test_oversized_or_missing_ciphertext_is_refused_before_age_runs(self):
        never = lambda *a, **k: self.fail("age ran")
        Path(self.cipher).write_bytes(b"x" * (100 + 65536 + 1))
        with self.assertRaisesRegex(age_crypto.CryptoError, "size limit"):
            age_crypto.decrypt_file(self.cipher, IDENTITY, 100, runner=never)
        with self.assertRaises(age_crypto.CryptoError):
            age_crypto.decrypt_file(self.cipher + ".missing", IDENTITY, 100, runner=never)


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "age is not installed")
class RealAgeRoundTripTests(unittest.TestCase):
    def test_github_shaped_archive_round_trips_and_rejects_wrong_key(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            keys = []
            for name in ("owner", "other"):
                subprocess.run(["age-keygen", "-o", str(work / name)], check=True, capture_output=True)
                text = (work / name).read_text()
                keys.append((text, next(line.split(": ")[1] for line in text.splitlines() if "public key" in line)))
            (owner_key, recipient), (other_key, _) = keys
            plan = os.urandom(300 * 1024)
            (work / "dns.tfplan").write_bytes(plan)
            (work / "manifest.json").write_bytes(b'{"format_version": 1}')
            for name in ("dns.tfplan", "manifest.json"):
                age_crypto.encrypt_file(work / name, work / (name + ".age"), recipient)
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                for name in ("dns.tfplan.age", "manifest.json.age"):
                    archive.write(work / name, name)
            data = buffer.getvalue()
            plan_cipher, _ = extract_private_payload(data, "sha256:" + hashlib.sha256(data).hexdigest())
            (work / "received.age").write_bytes(plan_cipher)
            self.assertEqual(age_crypto.decrypt_file(work / "received.age", owner_key, len(plan)), plan)
            with self.assertRaises(age_crypto.CryptoError):
                age_crypto.decrypt_file(work / "received.age", other_key, len(plan))


if __name__ == "__main__":
    unittest.main()
