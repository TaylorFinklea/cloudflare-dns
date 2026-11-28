import copy
import unittest

from scripts.plan_policy import PolicyError, check_import_only, check_normal


def plan(changes=None, outputs=None, **extra):
    value = {
        "complete": True,
        "applyable": True,
        "errored": False,
        "deferred_changes": [],
        "output_changes": outputs or {},
        "resource_changes": [] if changes is None else changes,
    }
    value.update(extra)
    return value


def change(actions, importing=None, kind="cloudflare_dns_record", address="cloudflare_dns_record.example"):
    item = {
        "mode": "managed",
        "type": kind,
        "provider_name": "registry.terraform.io/cloudflare/cloudflare",
        "address": address,
        "change": {"actions": actions},
    }
    if importing is not None:
        item["change"]["importing"] = importing
    return item


class PlanPolicyTests(unittest.TestCase):
    def test_opentofu_12_noop_shape_and_exact_import_provider_are_supported(self):
        # Captured shape from an isolated local OpenTofu 1.12 plan; v1.13 is separately required by workflow.
        check_normal({"format_version": "1.2", "terraform_version": "1.12.6", "errored": False})
        imported = plan([change(["no-op"], {"id": "zone/record"})])
        imported.update({"format_version": "1.2", "terraform_version": "1.12.6"})
        imported["resource_changes"][0]["provider_name"] = "registry.opentofu.org/cloudflare/cloudflare"
        imported.pop("complete")
        imported.pop("applyable")
        check_import_only(imported)
        with self.assertRaises(PolicyError):
            check_import_only({"format_version": "1.2", "terraform_version": "1.12.6", "errored": False})

    def test_import_only_accepts_only_imported_noops(self):
        check_import_only(plan([change(["no-op"], {"id": "zone/record"})]))

    def test_import_only_rejects_mutation_deletion_unknown_and_missing_import(self):
        bad_plans = [
            plan([change(["create"], {"id": "zone/record"})]),
            plan([change(["no-op"])]),
            plan([change(["no-op"], {"id": "zone/record"}, kind="aws_s3_bucket")]),
            plan([change(["delete", "create"], {"id": "zone/record"})]),
        ]
        for value in bad_plans:
            with self.subTest(plan=value), self.assertRaises(PolicyError):
                check_import_only(value)

    def test_import_only_rejects_duplicate_remote_ids_or_resource_addresses(self):
        duplicate_id = plan([
            change(["no-op"], {"id": "zone/record"}, address="cloudflare_dns_record.first"),
            change(["no-op"], {"id": "zone/record"}, address="cloudflare_dns_record.second"),
        ])
        duplicate_address = plan([
            change(["no-op"], {"id": "zone/record-1"}, address="cloudflare_dns_record.same"),
            change(["no-op"], {"id": "zone/record-2"}, address="cloudflare_dns_record.same"),
        ])
        for value in (duplicate_id, duplicate_address):
            with self.subTest(plan=value), self.assertRaises(PolicyError):
                check_import_only(value)

    def test_normal_allows_dns_create_and_update_but_not_delete_or_non_dns(self):
        check_normal(plan([change(["create"], address="cloudflare_dns_record.new"),
                           change(["update"], address="cloudflare_dns_record.old"),
                           change(["no-op"], address="cloudflare_dns_record.stable")]),
                     ["cloudflare_dns_record.new", "cloudflare_dns_record.old", "cloudflare_dns_record.stable"],
                     {"cloudflare_dns_record.new": {"zone_id": "zone", "expected_type": "A"}})
        bad_provider = change(["create"])
        bad_provider["provider_name"] = "registry.terraform.io/example/other"
        for item in [change(["delete"]), change(["delete", "create"]), change(["create"], kind="random_resource"), bad_provider]:
            with self.subTest(item=item), self.assertRaises(PolicyError):
                check_normal(plan([item]))

    def test_normal_rejects_imports(self):
        with self.assertRaisesRegex(PolicyError, "separate import-only stage"):
            check_normal(plan([change(["no-op"], {"id": "zone/record"})]))

    def test_normal_allows_only_complete_exact_pure_retirement_deletes(self):
        retirements = {
            "zone/one": {"address": "cloudflare_dns_record.one", "before": {
                "id": "one", "zone_id": "zone", "name": "one.example.test", "type": "CNAME",
                "content": "one.pages.dev", "ttl": 1, "proxied": True, "settings": {"flatten_cname": False}}},
            "zone/two": {"address": "cloudflare_dns_record.two", "before": {
                "id": "two", "zone_id": "zone", "name": "api.example.test", "type": "A",
                "content": "192.0.2.1", "ttl": 1, "proxied": False, "settings": {}}},
            "zone/three": {"address": "cloudflare_dns_record.three", "before": {
                "id": "three", "zone_id": "zone", "name": "_owner.api.example.test", "type": "TXT",
                "content": '"app-id"', "ttl": 1, "proxied": False, "settings": {}}},
        }
        for record_id, retirement in retirements.items():
            retirement["provider_before"] = copy.deepcopy(retirement["before"])
            retirement["provider_before"]["settings"] = (
                {"flatten_cname": False, "ipv4_only": False, "ipv6_only": False}
                if record_id == "zone/one" else
                {"flatten_cname": None, "ipv4_only": None, "ipv6_only": None})
        changes = []
        for item in retirements.values():
            change_item = change(["delete"], address=item["address"])
            change_item["change"].update({"before": copy.deepcopy(item["provider_before"]), "after": None})
            changes.append(change_item)
        noop = change(["no-op"], address="cloudflare_dns_record.mail")
        noop["change"].update({"before": {}, "after": {}})
        check_normal(plan(changes + [noop]),
                     [item["address"] for item in retirements.values()] + ["cloudflare_dns_record.mail"],
                     {}, retirements)
        wrong_provider_settings = copy.deepcopy(changes)
        wrong_provider_settings[1]["change"]["before"]["settings"]["ipv4_only"] = False
        with self.assertRaises(PolicyError):
            check_normal(plan(wrong_provider_settings + [noop]),
                         [item["address"] for item in retirements.values()] + ["cloudflare_dns_record.mail"],
                         {}, retirements)

    def test_retirement_rejects_partial_extra_replacement_and_unrelated_mutations(self):
        retirements = {
            "zone/one": {"address": "cloudflare_dns_record.one", "before": {"id": "one", "zone_id": "zone", "type": "A"}},
            "zone/two": {"address": "cloudflare_dns_record.two", "before": {"id": "two", "zone_id": "zone", "type": "A"}},
            "zone/three": {"address": "cloudflare_dns_record.three", "before": {"id": "three", "zone_id": "zone", "type": "TXT"}},
        }
        for retirement in retirements.values():
            retirement["provider_before"] = copy.deepcopy(retirement["before"])
        changes = []
        for item in retirements.values():
            change_item = change(["delete"], address=item["address"])
            change_item["change"].update({"before": copy.deepcopy(item["before"]), "after": None})
            changes.append(change_item)
        addresses = [item["address"] for item in retirements.values()]
        cases = []
        cases.append((changes[:-1], retirements))
        cases.append((changes + [change(["delete"], address="cloudflare_dns_record.extra")], retirements))
        replacement = copy.deepcopy(changes)
        replacement[0]["change"]["actions"] = ["delete", "create"]
        cases.append((replacement, retirements))
        other_mutation = copy.deepcopy(changes)
        other_mutation.append(change(["update"], address="cloudflare_dns_record.mail"))
        cases.append((other_mutation, retirements))
        wrong_before = copy.deepcopy(changes)
        wrong_before[0]["change"]["before"]["id"] = "different"
        cases.append((wrong_before, retirements))
        wrong_address = copy.deepcopy(changes)
        wrong_address[0]["address"] = "cloudflare_dns_record.other"
        cases.append((wrong_address, retirements))
        for bad_changes, approved in cases:
            with self.subTest(changes=bad_changes), self.assertRaises(PolicyError):
                check_normal(plan(bad_changes), addresses, {}, approved)

    def test_normal_delete_without_retirement_approval_fails_but_completed_noop_passes(self):
        with self.assertRaises(PolicyError):
            check_normal(plan([change(["delete"], address="cloudflare_dns_record.retired")]))
        check_normal(plan([change(["no-op"], address="cloudflare_dns_record.mail")]),
                     ["cloudflare_dns_record.mail"], {})

    def test_normal_accepts_no_change_plan_marked_not_applyable(self):
        check_normal(plan([], applyable=False))
        check_normal(plan([change(["no-op"])], applyable=False))
        missing_list = plan([], applyable=False)
        del missing_list["resource_changes"]
        check_normal(missing_list)
        null_list = plan([], applyable=False)
        null_list["resource_changes"] = None
        check_normal(null_list)
        with self.assertRaises(PolicyError):
            check_normal(plan([change(["update"])], applyable=False))
        with self.assertRaises(PolicyError):
            check_import_only(plan([change(["no-op"], {"id": "zone/record"})], applyable=False))

    def test_both_policies_reject_outputs_deferred_or_incomplete_plans(self):
        baseline = plan([change(["no-op"], {"id": "zone/record"})])
        bad_variants = [
            {"output_changes": {"token": {"actions": ["update"]}}},
            {"deferred_changes": [{"address": "cloudflare_dns_record.x"}]},
            {"complete": False},
            {"complete": None},
            {"errored": True},
        ]
        for update in bad_variants:
            value = copy.deepcopy(baseline)
            value.update(update)
            for policy in (check_import_only, check_normal):
                with self.subTest(policy=policy.__name__, update=update), self.assertRaises(PolicyError):
                    policy(value)


if __name__ == "__main__":
    unittest.main()
