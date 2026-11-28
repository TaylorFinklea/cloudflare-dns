import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import leak_check, sealed_source
from scripts.age_crypto import CryptoError
from scripts.cloudflare_dns import SafeError
from support import AGE_RECIPIENT, git_stage_all


ACCOUNT, ZONE, RECORD = "a" * 32, "b" * 32, "c" * 32
IDENTITY = "AGE-SECRET-KEY-1" + "Q" * 58


def documents():
    return {
        "records": {"resource": {"cloudflare_dns_record": {"one": {
            "zone_id": ZONE, "name": "host.private-zone.test", "type": "CNAME", "ttl": 300,
            "content": "origin.private-target.test", "lifecycle": {"prevent_destroy": True}}}},
            "import": [{"id": ZONE + "/" + RECORD, "to": "cloudflare_dns_record.one"}]},
        "ownership": {"format_version": 1, "inventory_ids": [ZONE + "/" + RECORD, ZONE + "/" + "d" * 32], "records": {
            ZONE + "/" + RECORD: {"disposition": "ordinary_dns", "expected_type": "CNAME",
                                  "address": "cloudflare_dns_record.one"},
            ZONE + "/" + "d" * 32: {"disposition": "external_service", "expected_type": "AAAA",
                                    "expected_metadata": {"origin_worker_id": "private-worker-name", "read_only": True},
                                    "owner": "Synthetic parent", "reason": "Synthetic."}}},
        "account_scope": {"format_version": 1, "scope_complete": True, "account_id": ACCOUNT, "zones": [
            {"id": ZONE, "name": "private-zone.test", "status": "active", "disposition": "adopt"}]},
    }


def write_plaintext(source_dir, docs=None):
    docs = documents() if docs is None else docs
    for name, relative in sealed_source.MEMBERS.items():
        path = Path(source_dir) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(docs[name]), encoding="utf-8")
    return docs


def fake_encrypt(data, target, recipient):
    Path(target).write_bytes(b"sealed:" + data[::-1])


def fake_decrypt(source, identity, max_bytes):
    data = Path(source).read_bytes()
    if identity != IDENTITY or not data.startswith(b"sealed:"):
        raise CryptoError("wrong key")
    return data[len(b"sealed:"):][::-1]


class SealedSourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "repo"
        self.private = Path(temp.name) / "private"
        self.root.mkdir()
        self.private.mkdir()
        self.source = self.private / "source"
        self.validated = []
        crypto = patch.multiple(sealed_source, encrypt_bytes=fake_encrypt, decrypt_file=fake_decrypt)
        crypto.start()
        self.addCleanup(crypto.stop)

    def seal(self, **kwargs):
        kwargs.setdefault("files", [])
        kwargs.setdefault("validator", lambda root, data_root: self.validated.append((root, data_root)))
        return sealed_source.seal(self.source, AGE_RECIPIENT, self.root, **kwargs)

    def test_seal_then_unseal_round_trips_all_three_documents_privately(self):
        expected = write_plaintext(self.source)
        self.seal(identity=IDENTITY)
        bundle = self.root / sealed_source.BUNDLE
        self.assertEqual(self.validated, [(self.root, self.source)])
        self.assertNotIn(b"private-zone", bundle.read_bytes()[::1])
        target = self.private / "opened"
        self.assertEqual(sealed_source.unseal(IDENTITY, target, bundle), expected)
        for name, relative in sealed_source.MEMBERS.items():
            path = target / relative
            self.assertEqual(json.loads(path.read_text()), expected[name])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        self.assertEqual([p.name for p in self.private.iterdir() if p.name.startswith(".")], [])
        self.assertEqual([p.name for p in bundle.parent.iterdir()], [bundle.name])

    def test_opening_into_a_shared_directory_leaves_that_directory_alone(self):
        write_plaintext(self.source)
        self.seal()
        shared = self.private.parent / "shared"
        shared.mkdir(mode=0o755)
        sealed_source.unseal(IDENTITY, shared / "opened", self.root / sealed_source.BUNDLE)
        self.assertEqual(stat.S_IMODE(shared.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((shared / "opened").stat().st_mode), 0o700)

    def test_unseal_replaces_a_stale_workspace_and_refuses_a_symlink(self):
        write_plaintext(self.source)
        self.seal()
        target = self.private / "opened"
        (target / "zones").mkdir(parents=True)
        (target / "unsealed-edit.json").write_text("{}")
        with self.assertRaisesRegex(SafeError, "already exists"):
            sealed_source.unseal(IDENTITY, target, self.root / sealed_source.BUNDLE)
        self.assertTrue((target / "unsealed-edit.json").exists())
        sealed_source.unseal(IDENTITY, target, self.root / sealed_source.BUNDLE, replace=True)
        self.assertFalse((target / "unsealed-edit.json").exists())
        self.assertTrue((target / "ownership.json").is_file())
        link = self.private / "link"
        link.symlink_to(target)
        with self.assertRaisesRegex(SafeError, "symlink"):
            sealed_source.unseal(IDENTITY, link, self.root / sealed_source.BUNDLE, replace=True)
        self.assertEqual(sorted(p.name for p in self.private.iterdir()), ["link", "opened", "source"])

    def test_failed_swap_restores_the_previous_private_source(self):
        write_plaintext(self.source)
        self.seal()
        target = self.private / "opened"
        target.mkdir()
        (target / "keep.json").write_text("{}")
        real_replace = os.replace

        def failing(source, destination):
            if Path(source).name.startswith(".unseal-"):
                raise OSError("disk full")
            return real_replace(source, destination)

        with patch.object(sealed_source.os, "replace", side_effect=failing), self.assertRaises(OSError):
            sealed_source.unseal(IDENTITY, target, self.root / sealed_source.BUNDLE, replace=True)
        self.assertTrue((target / "keep.json").exists())
        self.assertEqual(sorted(p.name for p in self.private.iterdir()), ["opened", "source"])

        def always_failing(source, destination):
            if Path(source).name.startswith(".unseal-") or Path(source).parent.name.startswith(".replaced-"):
                raise OSError("disk full")
            return real_replace(source, destination)

        with patch.object(sealed_source.os, "replace", side_effect=always_failing), self.assertRaises(OSError):
            sealed_source.unseal(IDENTITY, target, self.root / sealed_source.BUNDLE, replace=True)
        kept = [p for p in self.private.iterdir() if p.name.startswith(".replaced-")]
        self.assertEqual(len(kept), 1)
        self.assertTrue((kept[0] / "source" / "keep.json").exists())
        self.assertEqual([p.name for p in self.private.iterdir() if p.name.startswith(".unseal-")], [])

    def test_wrong_identity_or_malformed_bundle_fails_without_echoing_content(self):
        write_plaintext(self.source)
        self.seal()
        bundle = self.root / sealed_source.BUNDLE
        target = self.private / "opened"
        with self.assertRaises(SafeError):
            sealed_source.unseal("AGE-SECRET-KEY-1" + "Z" * 58, target, bundle)
        self.assertFalse(target.exists())
        good = documents()
        for bad in (b"not json private-zone.test", json.dumps([good]).encode(),
                    json.dumps({"format_version": 2, **good}).encode(),
                    json.dumps({"format_version": 1, **good, "provider": {}}).encode(),
                    json.dumps({"format_version": 1, **{k: v for k, v in good.items() if k != "ownership"}}).encode(),
                    json.dumps({"format_version": 1, **good, "records": []}).encode(),
                    b" " * (sealed_source.MAX_SOURCE_BYTES + 1)):
            with self.subTest(bad=bad[:24]), self.assertRaises(SafeError) as raised:
                sealed_source.parse(bad)
            self.assertNotIn("private-zone", str(raised.exception))

    def test_seal_refuses_invalid_source_leaks_and_a_bundle_that_does_not_open(self):
        write_plaintext(self.source)
        bundle = self.root / sealed_source.BUNDLE

        def invalid(root, data_root):
            raise SafeError("invalid")

        with self.assertRaisesRegex(SafeError, "invalid"):
            self.seal(validator=invalid)
        (self.root / "README.md").write_text("see host.Private-Zone.test\n")
        with self.assertRaisesRegex(SafeError, r"README\.md:1"):
            self.seal(files=["README.md"])
        with self.assertRaisesRegex(SafeError, "does not open"):
            self.seal(identity="AGE-SECRET-KEY-1" + "Z" * 58)
        with patch.object(sealed_source, "encrypt_bytes", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.seal()
        self.assertFalse(bundle.exists())
        self.assertEqual(list((self.root / "live").iterdir()) if (self.root / "live").exists() else [], [])
        (self.source / "ownership.json").write_text("{not json")
        with self.assertRaisesRegex(SafeError, "not valid JSON"):
            self.seal()
        self.assertEqual([p.name for p in self.private.iterdir()], ["source"])

    def test_diff_shows_only_what_changed_between_base_and_edited_source(self):
        base = documents()
        edited = documents()
        edited["records"]["resource"]["cloudflare_dns_record"]["one"]["content"] = "new.private-target.test"
        lines = sealed_source.diff(base, edited)
        self.assertIn("--- base/zones/records.tf.json", lines)
        self.assertEqual([line[0] + line[1:].strip() for line in lines if line.startswith(("+ ", "- "))],
                         ['-"content": "origin.private-target.test",', '+"content": "new.private-target.test",'])
        self.assertEqual(sealed_source.diff(base, documents()), [])


class LeakCheckTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tokens = leak_check.tokens(documents())

    def test_tokens_cover_ids_names_values_and_service_metadata_but_not_documentation_values(self):
        for expected in (ACCOUNT, ZONE, RECORD, "private-zone.test", "origin.private-target.test",
                         "private-worker-name"):
            self.assertIn(expected, self.tokens)
        self.assertNotIn("host.private-zone.test", self.tokens)
        docs = documents()
        record = docs["records"]["resource"]["cloudflare_dns_record"]["one"]
        for harmless in ("192.0.2.1", "2001:db8::1", "100::", "short"):
            record["content"] = harmless
            self.assertNotIn(harmless, leak_check.tokens(docs))
        record["content"] = '"V=Verification-Value."'
        self.assertIn("v=verification-value", leak_check.tokens(docs))
        record["name"] = "www"
        self.assertNotIn("www", leak_check.tokens(docs))
        record.update(comment="production", tags=["environment:production"])
        self.assertTrue({"production", "environment:production"}.isdisjoint(leak_check.tokens(docs)))
        record["content"] = "9.9.9.9"
        record["data"] = {"target": "srv.private-target.test.", "port": 443, "tag": "issue"}
        found = leak_check.tokens(docs)
        self.assertIn("9.9.9.9", found)
        record["content"] = "2606:4700:0:0:0:0:0:1111"
        self.assertLessEqual({"2606:4700::1111", "2606:4700:0000:0000:0000:0000:0000:1111"}, leak_check.tokens(docs))
        self.assertIn("srv.private-target.test", found)
        self.assertNotIn("issue", found)

    def test_scan_reports_file_and_line_only_and_exempts_exactly_the_bundle(self):
        (self.root / "live").mkdir()
        (self.root / "live" / "dns-source.json.age").write_text("private-zone.test")
        (self.root / "live" / "notes.txt").write_text("ok\nzone " + ZONE.upper() + "\n")
        (self.root / "docs.md").write_text("clean\n")
        (self.root / "host.private-zone.test.txt").write_text("clean\n")
        files = ["live/dns-source.json.age", "live/notes.txt", "docs.md", "host.private-zone.test.txt", "missing"]
        hits = leak_check.scan(self.tokens, self.root, sealed_source.BUNDLE, files)
        self.assertEqual(hits, [("live/notes.txt", 2), ("tracked path #4", 0)])
        with self.assertRaises(SafeError) as raised:
            leak_check.require_clean(documents(), self.root, sealed_source.BUNDLE, files)
        self.assertIn("live/notes.txt:2", str(raised.exception))
        self.assertTrue(all(token not in str(raised.exception).lower() for token in self.tokens))
        leak_check.require_clean(documents(), self.root, sealed_source.BUNDLE, ["docs.md"])

    def test_token_spanning_lines_is_still_reported(self):
        (self.root / "notes.txt").write_text("first half\nsecond half\n")
        self.assertEqual(leak_check.scan({"half\nsecond"}, self.root, sealed_source.BUNDLE, ["notes.txt"]),
                         [("notes.txt", 0)])

    def test_tracked_files_come_from_the_git_index_and_fail_closed_outside_a_repository(self):
        with self.assertRaises(SafeError):
            leak_check.tracked_files(self.root)
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True, env=env)
        (self.root / "staged.txt").write_text("x")
        (self.root / "untracked.txt").write_text("x")
        subprocess.run(["git", "add", "staged.txt"], cwd=self.root, check=True, env=env)
        self.assertEqual(leak_check.tracked_files(self.root), ["staged.txt"])

    def test_unreadable_tracked_file_fails_closed(self):
        (self.root / "locked.txt").write_text("private-zone.test\n")
        git_stage_all(self.root)
        (self.root / "locked.txt").write_text("clean\n")
        real_read = Path.read_bytes

        def read(path):
            if path.name == "locked.txt":
                raise PermissionError("denied")
            return real_read(path)

        with patch.object(Path, "read_bytes", read), self.assertRaisesRegex(SafeError, "could not be read"):
            leak_check.scan(self.tokens, self.root, sealed_source.BUNDLE)

    def test_default_scan_reads_both_the_staged_and_the_working_tree_version(self):
        git_stage_all(self.root)
        (self.root / "staged.txt").write_text("clean\nprivate-zone.test\n")
        (self.root / "edited.txt").write_text("clean\n")
        (self.root / "removed.txt").write_text("private-zone.test\n")
        git_stage_all(self.root)
        (self.root / "staged.txt").write_text("clean\n")
        (self.root / "edited.txt").write_text("clean\nclean\nprivate-zone.test\n")
        (self.root / "removed.txt").unlink()
        self.assertEqual(leak_check.scan(self.tokens, self.root, sealed_source.BUNDLE),
                         [("edited.txt", 3), ("removed.txt", 1), ("staged.txt", 2)])


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "age is not installed")
class RealAgeSealTests(unittest.TestCase):
    def test_real_age_seal_opens_only_with_the_matching_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            keys = {}
            for name in ("owner", "other"):
                subprocess.run(["age-keygen", "-o", str(work / name)], check=True, capture_output=True)
                keys[name] = (work / name).read_text()
            recipient = next(line.split(": ")[1] for line in keys["owner"].splitlines() if "public key" in line)
            source, root = work / "private" / "source", work / "repo"
            root.mkdir()
            expected = write_plaintext(source)
            sealed_source.seal(source, recipient, root, identity=keys["owner"], files=[],
                               validator=lambda root, data_root: None)
            bundle = root / sealed_source.BUNDLE
            self.assertNotIn(b"private-zone", bundle.read_bytes())
            self.assertEqual(sealed_source.unseal(keys["owner"], work / "private" / "opened", bundle), expected)
            with self.assertRaises(SafeError):
                sealed_source.unseal(keys["other"], work / "private" / "other", bundle)
            with self.assertRaisesRegex(SafeError, "does not open"):
                sealed_source.seal(source, recipient, root, identity=keys["other"], files=[],
                                   validator=lambda root, data_root: None)


if __name__ == "__main__":
    unittest.main()
