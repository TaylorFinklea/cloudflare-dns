import json
import tempfile
import unittest
from pathlib import Path

from unittest.mock import patch

from scripts.config_check import prepare, validate_config, validate_strict_source
from scripts.cloudflare_dns import SafeError

from support import RETIREMENT_PINS

_pins = patch.dict("scripts.config_check.RETIREMENT_SETTINGS", RETIREMENT_PINS)


def setUpModule():
    _pins.start()


def tearDownModule():
    _pins.stop()


class ConfigCheckTests(unittest.TestCase):
    def fixture(self):
        document = {"resource": {"cloudflare_dns_record": {
            "dns_a": {"zone_id": "zone-a", "name": "example.test", "type": "A", "ttl": 300,
                      "content": "192.0.2.1", "lifecycle": {"prevent_destroy": True}},
        }}, "import": [{"id": "zone-a/record-a", "to": "cloudflare_dns_record.dns_a"}]}
        manifest = {"format_version": 1, "inventory_ids": ["zone-a/record-a", "zone-b/managed"], "records": {
            "zone-a/record-a": {"disposition": "ordinary_dns", "expected_type": "A",
                                 "address": "cloudflare_dns_record.dns_a"},
            "zone-b/managed": {"disposition": "external_service", "expected_type": "AAAA",
                               "expected_metadata": {"read_only": True, "origin_worker_id": "synthetic"},
                               "owner": "synthetic-parent", "reason": "Synthetic external owner."},
        }}
        return document, manifest

    def test_validates_complete_partition_and_generates_mode_specific_source(self):
        document, manifest = self.fixture()
        result = validate_config(document, manifest)
        self.assertEqual(result["external_count"], 1)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, ownership, output = root / "records.json", root / "ownership.json", root / "prepared.json"
            source.write_text(json.dumps(document), encoding="utf-8")
            ownership.write_text(json.dumps(manifest), encoding="utf-8")
            prepare(str(source), str(ownership), "normal", str(output))
            prepared = json.loads(output.read_text(encoding="utf-8"))
            self.assertNotIn("import", prepared)
            prepare(str(source), str(ownership), "import-only", str(output))
            prepared = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(len(prepared["import"]), 1)

    def test_rejects_unmatched_scope_duplicate_import_or_wrong_zone(self):
        document, manifest = self.fixture()
        for mutate in (
            lambda d: d["import"].append(dict(d["import"][0])),
            lambda d: d["import"][0].update(id="other-zone/record-a"),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(type="AAAA"),
        ):
            bad = json.loads(json.dumps(document))
            mutate(bad)
            with self.subTest(bad=bad), self.assertRaises(SafeError):
                validate_config(bad, manifest)

    def test_exact_retirement_manifest_is_explicit_and_completed_source_stays_noop_safe(self):
        document, manifest = self.fixture()
        zone = "dddddddddddddddddddddddddddddddd"
        definitions = [
            ("11111111111111111111111111111111", "dns_11111111111111111111111111111111_17898af2372e",
             "retired.example.test", "CNAME", "retired-site.pages.example", True,
             {"flatten_cname": False}, {"flatten_cname": False, "ipv4_only": False, "ipv6_only": False}),
            ("22222222222222222222222222222222", "dns_22222222222222222222222222222222_96218d097321",
             "api.retired.example.test", "A", "192.0.2.44", False,
             {}, {"flatten_cname": None, "ipv4_only": None, "ipv6_only": None}),
            ("33333333333333333333333333333333", "dns_33333333333333333333333333333333_e73581ab05a9",
             "_verify.api.retired.example.test", "TXT", '"example-verification"', False,
             {}, {"flatten_cname": None, "ipv4_only": None, "ipv6_only": None}),
        ]
        records = {}
        for record_id, label, name, record_type, content, proxied, api_settings, provider_settings in definitions:
            remote_id = zone + "/" + record_id
            address = "cloudflare_dns_record." + label
            before = {"id": record_id, "zone_id": zone, "name": name, "type": record_type,
                      "content": content, "ttl": 1, "proxied": proxied, "settings": api_settings, "tags": []}
            provider_before = dict(before, settings=provider_settings)
            manifest["inventory_ids"].append(remote_id)
            manifest["records"][remote_id] = {"disposition": "approved_retirement",
                                               "expected_type": record_type, "address": address}
            records[remote_id] = {"address": address, "before": before, "provider_before": provider_before}
        manifest["retirements"] = {"format_version": 1, "records": records}
        result = validate_config(document, manifest)
        self.assertEqual(result["retirement_count"], 3)
        for bad in (
            dict(manifest, retirements={"format_version": 1, "records": {
                **records, zone + "/11111111111111111111111111111111":
                    dict(records[zone + "/11111111111111111111111111111111"], address="cloudflare_dns_record.other")}}),
            dict(manifest, retirements={"format_version": 1, "records": {
                **records, zone + "/11111111111111111111111111111111":
                    dict(records[zone + "/11111111111111111111111111111111"], provider_before=dict(
                        records[zone + "/11111111111111111111111111111111"]["provider_before"], content="wrong"))}}),
            dict(manifest, retirements={"format_version": 1, "records": {
                **records, zone + "/22222222222222222222222222222222":
                    dict(records[zone + "/22222222222222222222222222222222"], provider_before=dict(
                        records[zone + "/22222222222222222222222222222222"]["provider_before"], settings={}))}}),
        ):
            with self.subTest(bad=bad), self.assertRaises(SafeError):
                validate_config(document, bad)

        completed = json.loads(json.dumps(manifest))
        completed["retirement_status"] = "completed"
        for remote_id in records:
            completed["inventory_ids"].remove(remote_id)
            del completed["records"][remote_id]
        self.assertEqual(validate_config(document, completed)["retirement_count"], 0)
        remote_id = next(iter(records))
        completed["records"][remote_id] = manifest["records"][remote_id]
        completed["inventory_ids"].append(remote_id)
        with self.assertRaisesRegex(SafeError, "Completed retirements"):
            validate_config(document, completed)

    def test_strict_source_accepts_only_plain_dns_records_and_imports(self):
        document, manifest = self.fixture()
        record = document["resource"]["cloudflare_dns_record"]["dns_a"]
        record.update(proxied=False, tags=["a"], settings={"flatten_cname": None}, comment="note",
                      content="literal $${not_evaluated} and 100%%{",
                      data={"flags": 0, "tag": "issue"})
        interpolation, directive = "$" + "{", "%" + "{"
        # OpenTofu reads two or more markers before a brace as an escaped literal, so these are plain text.
        record["tags"] = ["$$" + interpolation + "x}", "%%" + directive + " x }"]
        validate_strict_source(document)
        validate_config(document, manifest)
        mutations = (
            lambda d: d.update(provider={"cloudflare": {}}),
            lambda d: d.update(data={"external": {"x": {"program": ["sh"]}}}),
            lambda d: d.update(terraform={"backend": {}}),
            lambda d: d.pop("import"),
            lambda d: d["resource"].update(null_resource={"x": {}}),
            lambda d: d["resource"]["cloudflare_dns_record"].update({"bad label": dict(record)}),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(provisioner={"local-exec": {}}),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(connection={"host": "x"}),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(count=2),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(for_each=["a"]),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(depends_on=["null_resource.x"]),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(provider="cloudflare.other"),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(dynamic={"data": {}}),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update({"//": "comment"}),
            lambda d: d.update({"//": "comment"}),
            lambda d: d["resource"].update({"cloudflare_dns_record": [d["resource"]["cloudflare_dns_record"]]}),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(lifecycle={"prevent_destroy": False}),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].pop("lifecycle"),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(type="NS"),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(ttl=True),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(proxied="true"),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(settings={"other": True}),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(tags=[1]),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(data={"program": "sh"}),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(content=interpolation + 'file("/etc/passwd")}'),
            lambda d: d["resource"]["cloudflare_dns_record"]["dns_a"].update(comment=directive + " if true }x" + directive + " endif }"),
            lambda d: d["import"][0].update(id=interpolation + "var.x}"),
            lambda d: d["import"][0].update(to='file("/etc/passwd")'),
            lambda d: d["import"][0].update(to="module.x.cloudflare_dns_record.dns_a"),
            lambda d: d["import"][0].update(provider="cloudflare.other"),
            lambda d: d["import"][0].update(for_each=["a"]),
            lambda d: d["import"][0].update(id=7),
            lambda d: d["import"].append("cloudflare_dns_record.dns_a"),
        )
        for index, mutate in enumerate(mutations):
            bad = json.loads(json.dumps(document))
            mutate(bad)
            with self.subTest(index=index), self.assertRaisesRegex(SafeError, "plain DNS records"):
                validate_config(bad, manifest)


if __name__ == "__main__":
    unittest.main()
