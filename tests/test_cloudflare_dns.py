import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from scripts import cloudflare_dns as dns


ZONE = {"id": "zone-1", "name": "example.test"}


def record(record_id, name, kind, **extra):
    base = {"id": record_id, "zone_id": "zone-1", "name": name, "type": kind, "ttl": 300}
    base.update(extra)
    return base


def ownership(records):
    return {"format_version": 1, "inventory_ids": ["zone-1/{}".format(item["id"]) for item in records], "records": {
        "zone-1/{}".format(item["id"]): {"disposition": "ordinary_dns", "expected_type": item["type"]}
        for item in records
    }}


class TerraformGenerationTests(unittest.TestCase):
    def test_supported_synthetic_record_types_and_imports(self):
        records = [
            record("a", "example.test", "A", content="192.0.2.1", proxied=True, settings={"ipv4_only": True}, private_routing=True),
            record("aaaa", "v6.example.test", "AAAA", content="2001:db8::1", proxied=True, settings={"ipv6_only": True}),
            record("cname", "www.example.test", "CNAME", content="origin.example.test", proxied=False, settings={"flatten_cname": True}),
            record("mx", "example.test", "MX", content="mail.example.test", priority=10),
            record("txt", "example.test", "TXT", content='$$/100%%/$${literal}/%%{literal}/${literal}/%{literal}/currency$5/C:\\path/雪'),
            record("caa", "example.test", "CAA", data={"flags": 0, "tag": "issue", "value": "ca.example"}),
            record("srv", "_sip._tcp.example.test", "SRV", priority=10, data={"port": 5060, "priority": 10, "target": "sip.example.test", "weight": 5}),
            record("svcb", "svc.example.test", "SVCB", data={"priority": 1, "target": "svc.example.test"}),
        ]
        doc, count = dns.build_terraform({"format_version": 1, "zones": [{**ZONE, "records": records}]}, ownership(records))
        self.assertEqual(count, 8)
        self.assertEqual(len(doc["import"]), 8)
        resource_map = doc["resource"]["cloudflare_dns_record"]
        self.assertEqual(len(resource_map), 8)
        by_type = {attrs["type"]: attrs for attrs in resource_map.values()}
        self.assertEqual(by_type["A"]["content"], "192.0.2.1")
        self.assertEqual(by_type["MX"]["priority"], 10)
        self.assertTrue(by_type["CNAME"]["lifecycle"]["prevent_destroy"])
        self.assertEqual(by_type["A"]["settings"], {"ipv4_only": True})
        self.assertTrue(by_type["A"]["private_routing"])
        self.assertEqual(by_type["AAAA"]["settings"], {"ipv6_only": True})
        self.assertEqual(by_type["CNAME"]["settings"], {"flatten_cname": True})
        self.assertEqual(by_type["TXT"]["content"], '$$/100%%/$$${literal}/%%%{literal}/$${literal}/%%{literal}/currency$5/C:\\path/雪')
        self.assertEqual(doc["import"][0]["id"], "zone-1/a")

    def test_record_identity_is_stable_and_unique_for_duplicate_names(self):
        records = [
            record("one", "same.example.test", "A", content="192.0.2.1"),
            record("two", "same.example.test", "A", content="192.0.2.2"),
        ]
        snapshot = {"format_version": 1, "zones": [{**ZONE, "records": records}]}
        first, _ = dns.build_terraform(snapshot, ownership(records))
        second, _ = dns.build_terraform(snapshot, ownership(records))
        self.assertEqual(first, second)
        self.assertEqual(len(first["resource"]["cloudflare_dns_record"]), 2)

    def test_record_label_does_not_change_when_dns_name_changes(self):
        before = {"format_version": 1, "zones": [{**ZONE, "records": [record("record-1", "old.example.test", "A", content="192.0.2.1")]}]}
        after = {"format_version": 1, "zones": [{**ZONE, "records": [record("record-1", "new.example.test", "A", content="192.0.2.1")]}]}
        self.assertEqual(
            list(dns.build_terraform(before, ownership(before["zones"][0]["records"]))[0]["resource"]["cloudflare_dns_record"]),
            list(dns.build_terraform(after, ownership(after["zones"][0]["records"]))[0]["resource"]["cloudflare_dns_record"]),
        )

    def test_empty_snapshot_does_not_generate_adoption_state(self):
        with self.assertRaisesRegex(dns.SafeError, "no DNS records"):
            dns.build_terraform({"format_version": 1, "zones": [{**ZONE, "records": []}]}, {"format_version": 1, "inventory_ids": [], "records": {}})

    def test_unknown_fields_types_and_nested_data_fail_closed(self):
        cases = [
            record("x", "x.example.test", "A", content="192.0.2.1", managed=True),
            record("x", "x.example.test", "HTTPS", content="1 ."),
            record("x", "x.example.test", "CAA", data={"flags": 0, "future_schema": "x"}),
            record("x", "x.example.test", "A", content="192.0.2.1", meta={"shadow": True}),
            record("x", "x.example.test", "A", content="192.0.2.1", meta={"read_only": True}),
            record("x", "x.example.test", "A", content="192.0.2.1", meta={"origin_worker_id": "worker-id"}),
            record("x", "x.example.test", "CAA", content="0 issue ca.example", data={"flags": 0, "tag": "issue", "value": "ca.example"}),
        ]
        for item in cases:
            with self.subTest(record=item):
                with self.assertRaises(dns.SafeError):
                    dns.build_terraform({"format_version": 1, "zones": [{**ZONE, "records": [item]}]}, ownership([item]))

    def test_null_comment_and_benign_metadata_are_omitted(self):
        item = record("x", "x.example.test", "A", content="192.0.2.1", comment=None, meta={"read_only": False, "origin_worker_id": None})
        doc, _ = dns.build_terraform({"format_version": 1, "zones": [{**ZONE, "records": [item]}]}, ownership([item]))
        attrs = next(iter(doc["resource"]["cloudflare_dns_record"].values()))
        self.assertNotIn("comment", attrs)
        self.assertNotIn("meta", attrs)

    def test_complete_ownership_partition_accepts_exact_worker_email_and_r2_metadata(self):
        ordinary = record("ordinary", "a.example.test", "A", content="192.0.2.1")
        worker = record("worker", "worker.example.test", "AAAA", content="2001:db8::1",
                        meta={"read_only": True, "origin_worker_id": "synthetic-worker-id"})
        email = record("email", "email.example.test", "AAAA", content="2001:db8::2",
                       meta={"read_only": True, "email_routing": True})
        r2 = record("r2", "r2.example.test", "AAAA", content="2001:db8::3",
                    meta={"read_only": True, "r2_bucket": "synthetic-bucket"})
        externals = [worker, email, r2]
        snapshot = {"format_version": 1, "zones": [{**ZONE, "records": [ordinary] + externals}]}
        manifest = ownership([ordinary])
        manifest["inventory_ids"].extend("zone-1/{}".format(item["id"]) for item in externals)
        for item in externals:
            manifest["records"]["zone-1/{}".format(item["id"])] = {
                "disposition": "external_service", "expected_type": item["type"],
                "expected_metadata": item["meta"], "owner": "synthetic-parent",
                "reason": "Synthetic confirmed service ownership.",
            }
        doc, count = dns.build_terraform(snapshot, manifest)
        self.assertEqual(count, 1)
        self.assertEqual(len(doc["import"]), 1)
        invalid_shapes = [
            ("worker", {"read_only": True, "origin_worker_id": "synthetic-worker-id", "shadow": True}),
            ("worker", {"read_only": False, "origin_worker_id": "synthetic-worker-id"}),
            ("email", {"read_only": True, "email_routing": False}),
            ("r2", {"read_only": True, "r2_bucket": ""}),
            ("email", {"read_only": True, "email_routing": True, "future_flag": True}),
        ]
        for record_id, invalid_meta in invalid_shapes:
            invalid_snapshot = {"format_version": 1, "zones": [{**ZONE, "records": [ordinary] + [
                {**item, "meta": invalid_meta} if item["id"] == record_id else item for item in externals
            ]}]}
            invalid_manifest = json.loads(json.dumps(manifest))
            invalid_manifest["records"]["zone-1/{}".format(record_id)]["expected_metadata"] = invalid_meta
            with self.subTest(record_id=record_id, invalid_meta=invalid_meta), self.assertRaises(dns.SafeError):
                dns.build_terraform(invalid_snapshot, invalid_manifest)

    def test_moved_zone_empty_metadata_requires_explicit_external_exception(self):
        item = record("moved", "moved.example.test", "A", content="192.0.2.4", meta={})
        active = record("active", "active.example.test", "A", content="192.0.2.5", zone_id="zone-2")
        moved_zone = {"id": "zone-1", "name": "moved.example.test", "status": "moved", "records": [item]}
        active_zone = {"id": "zone-2", "name": "active.example.test", "status": "active", "records": [active]}
        manifest = {"format_version": 1, "inventory_ids": ["zone-1/moved", "zone-2/active"], "records": {
            "zone-1/moved": {"disposition": "external_service", "expected_type": "A", "expected_metadata": {},
                             "owner": "moved-domain exception", "reason": "Reviewed as outside active adoption scope."},
            "zone-2/active": {"disposition": "ordinary_dns", "expected_type": "A"}}}
        doc, count = dns.build_terraform({"format_version": 1, "zones": [moved_zone, active_zone]}, manifest)
        self.assertEqual(count, 1)
        self.assertEqual(len(doc["import"]), 1)
        with self.assertRaises(dns.SafeError):
            dns.build_terraform({"format_version": 1, "zones": [{**moved_zone, "status": "active"}, active_zone]}, manifest)

    def test_duplicate_record_ids_fail_inventory(self):
        payloads = [
            [{"id": "z", "name": "example.test", "account": {"id": "acct"}, "status": "active"}],
            [{"id": "x", "zone_id": "z", "name": "x", "type": "A", "ttl": 300, "content": "192.0.2.1"}] * 2,
        ]
        def fake_get(endpoint, token):
            return payloads.pop(0)
        with mock.patch.object(dns, "_get_all", side_effect=fake_get):
            with self.assertRaisesRegex(dns.SafeError, "duplicate DNS record"):
                dns.collect_inventory("not-a-real-token")

    def test_private_write_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, ".private", "snapshot.json")
            dns._atomic_private_write(__import__("pathlib").Path(target), "{}\n")
            self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(target)).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)


class InventoryTests(unittest.TestCase):
    def test_paginates_zones_and_records_without_active_filter(self):
        seen = []
        def fake_request(url, token):
            seen.append(url)
            if "/zones?" in url:
                page = int(url.rsplit("page=", 1)[1])
                return ([{"id": "z{}".format(page), "name": "z{}.test".format(page), "account": {"id": "acct"}, "status": "active"}], {
                    "page": page, "per_page": 50, "count": 1, "total_count": 2, "total_pages": 2,
                })
            page = int(url.rsplit("page=", 1)[1])
            zone_id = url.split("/zones/", 1)[1].split("/", 1)[0]
            return ([{"id": "r{}{}".format(zone_id, page), "zone_id": zone_id, "name": "x.test", "type": "A", "ttl": 300, "content": "192.0.2.1"}], {
                "page": page, "per_page": 50, "count": 1, "total_count": 2, "total_pages": 2,
            })
        with mock.patch.object(dns, "_request_json", side_effect=fake_request):
            result = dns.collect_inventory("fake")
        self.assertEqual(len(result["zones"]), 2)
        self.assertEqual(sum(len(z["records"]) for z in result["zones"]), 4)
        self.assertTrue(all("per_page=50" in url for url in seen))
        self.assertTrue(all("status=active" not in url for url in seen))

    def test_pagination_metadata_must_stay_complete_and_consistent(self):
        row = {"id": "x", "name": "x.test"}
        cases = [
            ([( [row], {"page": 1, "per_page": 50, "count": 1, "total_count": 2, "total_pages": 3}), ([row], None)], "pagination metadata"),
            ([( [row], {"page": 1, "per_page": 50, "count": 1, "total_count": 2, "total_pages": 3}), ([row], {"page": 2, "per_page": 50, "count": 1, "total_count": 2, "total_pages": 2})], "changed during inventory"),
            ([( [row], {"page": 1, "per_page": 50, "count": 1, "total_count": 2, "total_pages": 2}), ([row], {"page": 3, "per_page": 50, "count": 1, "total_count": 2, "total_pages": 2})], "inconsistent pagination"),
            ([( [row], {"page": 1, "per_page": 50, "count": 1, "total_count": 3, "total_pages": 1})], "incomplete inventory"),
            ([( [row], {"page": 1, "per_page": 50, "count": 0, "total_count": 1, "total_pages": 1})], "page result count"),
        ]
        for pages, expected in cases:
            with self.subTest(expected=expected):
                with mock.patch.object(dns, "_request_json", side_effect=pages):
                    with self.assertRaisesRegex(dns.SafeError, expected):
                        dns._get_all("/zones", "fake")

    def test_zero_page_empty_result_is_valid(self):
        metadata = {"page": 1, "per_page": 50, "count": 0, "total_count": 0, "total_pages": 0}
        with mock.patch.object(dns, "_request_json", return_value=([], metadata)):
            self.assertEqual(dns._get_all("/zones", "fake"), [])

    def test_http_errors_never_expose_response_body(self):
        class ResponseError(Exception):
            code = 403
            def read(self):
                return b"secret record value or token"
        with mock.patch.object(dns.urllib.request, "urlopen", side_effect=__import__("urllib.error").error.HTTPError("https://api.invalid", 403, "denied", {}, None)):
            with self.assertRaises(dns.SafeError) as caught:
                dns._request_json("https://api.invalid", "fake-token")
        self.assertNotIn("fake-token", str(caught.exception))
        self.assertNotIn("secret", str(caught.exception))
        self.assertIn("403", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
