import json
import tempfile
import unittest
from pathlib import Path

from unittest.mock import patch

from scripts.cloudflare_dns import SafeError
from scripts.validate_source import validate_source

from support import RETIREMENT_PINS, retirement_manifest


ZONE = "a" * 32
MOVED = "b" * 32


class Result:
    def __init__(self, code=0):
        self.returncode = code


class ValidateSourceTests(unittest.TestCase):
    def source_tree(self, root):
        (root / "zones").mkdir()
        scope = {"format_version": 1, "scope_complete": True, "account_id": "c" * 32,
                 "zones": [{"id": ZONE, "name": "example.test", "status": "active", "disposition": "adopt"},
                           {"id": MOVED, "name": "moved.test", "status": "moved",
                            "disposition": "outside_scope", "reason": "Synthetic moved zone."}]}
        ownership = {"format_version": 1, "inventory_ids": [ZONE + "/one"], "records": {
            ZONE + "/one": {"disposition": "ordinary_dns", "expected_type": "A",
                             "address": "cloudflare_dns_record.one"}}}
        source = {"resource": {"cloudflare_dns_record": {"one": {
            "zone_id": ZONE, "name": "example.test", "type": "A", "content": "192.0.2.1", "ttl": 300,
            "lifecycle": {"prevent_destroy": True}}}},
            "import": [{"id": ZONE + "/one", "to": "cloudflare_dns_record.one"}]}
        (root / "account-scope.json").write_text(json.dumps(scope))
        (root / "ownership.json").write_text(json.dumps(ownership))
        (root / "zones" / "records.tf.json").write_text(json.dumps(source))
        (root / "versions.tf").write_text('terraform { required_version = "= 1.13.2" }\n')
        (root / ".terraform.lock.hcl").write_text("# synthetic lock\n")
        return scope, ownership, source

    def test_materializes_full_reviewed_source_and_runs_backend_free_tofu(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.source_tree(root)
            calls = []

            def runner(command, **kwargs):
                calls.append(command)
                self.assertNotIn("backend.tf", {p.name for p in kwargs["cwd"].iterdir()})
                materialized = json.loads((kwargs["cwd"] / "dns_records.tf.json").read_text())
                self.assertNotIn("import", materialized)
                self.assertEqual(len(materialized["resource"]["cloudflare_dns_record"]), 1)
                return Result()

            validate_source(root, tofu="synthetic-tofu", runner=runner)
            self.assertEqual([call[1] for call in calls], ["init", "validate"])
            self.assertIn("-backend=false", calls[0])
            self.assertIn("-lockfile=readonly", calls[0])

    def test_missing_or_partial_reviewed_source_fails_before_tofu(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.source_tree(root)
            for relative in ("account-scope.json", "ownership.json", "zones/records.tf.json"):
                path = root / relative
                original = path.read_bytes()
                path.unlink()
                with self.subTest(relative=relative), self.assertRaises(SafeError):
                    validate_source(root, runner=lambda *_args, **_kwargs: self.fail("tofu ran"))
                path.write_bytes(original)

    def test_resource_in_moved_zone_is_rejected_before_tofu(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, ownership, source = self.source_tree(root)
            address = "cloudflare_dns_record.two"
            source["resource"]["cloudflare_dns_record"]["two"] = {
                "zone_id": MOVED, "name": "moved.test", "type": "A", "content": "192.0.2.2", "ttl": 300,
                "lifecycle": {"prevent_destroy": True}}
            ownership["planned_creates"] = {address: {"zone_id": MOVED, "expected_type": "A"}}
            (root / "ownership.json").write_text(json.dumps(ownership))
            (root / "zones" / "records.tf.json").write_text(json.dumps(source))
            with self.assertRaisesRegex(SafeError, "outside adopted"):
                validate_source(root, runner=lambda *_args, **_kwargs: self.fail("tofu ran"))

    def test_provider_failure_keeps_diagnostic_and_record_value_private(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.source_tree(root)
            def runner(command, **kwargs):
                kwargs["stdout"].write(b"private-record-value: 192.0.2.1\n")
                return Result(1)
            with self.assertRaises(SafeError) as raised:
                validate_source(root, runner=runner)
            self.assertNotIn("192.0.2.1", str(raised.exception))

    def test_raw_retirement_manifest_allows_a_later_reviewed_create(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, ownership, source = self.source_tree(root)
            entries, retirements = retirement_manifest()
            ownership["records"].update(entries)
            ownership["inventory_ids"].extend(entries)
            ownership["retirements"] = retirements
            address = "cloudflare_dns_record.dns_future_reviewed_create"
            source["resource"]["cloudflare_dns_record"]["dns_future_reviewed_create"] = {
                "zone_id": ZONE, "name": "future.example.test", "type": "A", "ttl": 300,
                "content": "192.0.2.100", "lifecycle": {"prevent_destroy": True}}
            ownership["planned_creates"] = {address: {"zone_id": ZONE, "expected_type": "A"}}
            (root / "zones" / "records.tf.json").write_text(json.dumps(source), encoding="utf-8")
            (root / "ownership.json").write_text(json.dumps(ownership), encoding="utf-8")

            calls = []
            def runner(command, **kwargs):
                calls.append(command)
                materialized = json.loads((kwargs["cwd"] / "dns_records.tf.json").read_text())
                self.assertNotIn("import", materialized)
                self.assertIn("dns_future_reviewed_create", materialized["resource"]["cloudflare_dns_record"])
                return Result()

            with patch.dict("scripts.config_check.RETIREMENT_SETTINGS", RETIREMENT_PINS):
                validate_source(root, tofu="synthetic-tofu", runner=runner)
            self.assertEqual([call[1] for call in calls], ["init", "validate"])
            with self.assertRaisesRegex(SafeError, "exact approved record IDs"):
                validate_source(root, runner=lambda *_args, **_kwargs: self.fail("tofu ran"))

    def test_data_root_is_separate_from_the_provider_configuration_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root, data = Path(temp) / "repo", Path(temp) / "data"
            root.mkdir()
            data.mkdir()
            self.source_tree(data)
            for name in ("versions.tf", ".terraform.lock.hcl"):
                (data / name).rename(root / name)
            calls = []

            def runner(command, **kwargs):
                calls.append(command[1])
                self.assertEqual({"versions.tf", ".terraform.lock.hcl"} - {p.name for p in kwargs["cwd"].iterdir()}, set())
                return Result()

            validate_source(root, tofu="synthetic-tofu", runner=runner, data_root=data)
            self.assertEqual(calls, ["init", "validate"])
            with self.assertRaises(SafeError):
                validate_source(root, runner=lambda *_args, **_kwargs: self.fail("tofu ran"))

    def test_command_line_requires_the_data_root_to_be_named(self):
        from scripts import validate_source as module
        for argv in ([], ["example", "extra"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as raised:
                module.main(argv)
            self.assertIn("DATA_ROOT", str(raised.exception))
        with patch.object(module, "validate_source") as validate:
            self.assertEqual(module.main(["example"]), 0)
        validate.assert_called_once_with(data_root="example")

    def test_committed_example_zone_is_a_complete_valid_source(self):
        repo = Path(__file__).resolve().parents[1]
        calls = []

        def runner(command, **kwargs):
            calls.append(command[1])
            return Result()

        validate_source(repo, tofu="synthetic-tofu", runner=runner, data_root=repo / "example")
        self.assertEqual(calls, ["init", "validate"])
        records = json.loads((repo / "example" / "zones" / "records.tf.json").read_text())
        names = [attrs["name"] for attrs in records["resource"]["cloudflare_dns_record"].values()]
        self.assertTrue(names and all(name.endswith(("example.com", "example.net")) for name in names))


if __name__ == "__main__":
    unittest.main()
