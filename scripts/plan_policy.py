#!/usr/bin/env python3
"""Fail-closed policies for Terraform JSON plans."""

import argparse
import json
import sys


class PolicyError(Exception):
    pass


CLOUDFLARE_PROVIDERS = {
    "registry.opentofu.org/cloudflare/cloudflare",
    "registry.terraform.io/cloudflare/cloudflare",
}


def _load(path):
    try:
        with open(path, "r", encoding="utf-8") as source:
            plan = json.load(source)
    except (OSError, json.JSONDecodeError):
        raise PolicyError("Plan JSON is unreadable or invalid.")
    if not isinstance(plan, dict):
        raise PolicyError("Plan JSON root must be an object.")
    return plan


def _base_checks(plan):
    tofu_json_v12 = plan.get("format_version") == "1.2" and isinstance(plan.get("terraform_version"), str)
    if tofu_json_v12 and "complete" in plan and plan.get("complete") is not True:
        raise PolicyError("OpenTofu plan explicitly reports incomplete changes.")
    if tofu_json_v12 and "applyable" in plan and not isinstance(plan.get("applyable"), bool):
        raise PolicyError("OpenTofu plan has an invalid applyable marker.")
    if not tofu_json_v12 and plan.get("complete") is not True:
        raise PolicyError("Plan is incomplete or lacks an explicit complete=true marker.")
    if not tofu_json_v12 and not isinstance(plan.get("applyable"), bool):
        raise PolicyError("Plan lacks an explicit applyable marker.")
    if plan.get("deferred_changes") not in (None, []):
        raise PolicyError("Plan contains deferred changes.")
    if plan.get("errored") is True:
        raise PolicyError("Plan reports an error.")
    if plan.get("output_changes") not in (None, {}):
        raise PolicyError("Plan contains output changes.")
    changes = plan.get("resource_changes", [])
    if changes is None:
        changes = []
    if not isinstance(changes, list):
        raise PolicyError("Plan lacks a complete resource_changes list.")
    return changes


def check_import_only(plan, expected_imports=None):
    changes = _base_checks(plan)
    tofu_json_v12 = plan.get("format_version") == "1.2" and isinstance(plan.get("terraform_version"), str)
    if plan.get("applyable") is not True and not (tofu_json_v12 and "applyable" not in plan):
        raise PolicyError("Import-only plan is not explicitly applyable.")
    if not changes:
        raise PolicyError("Import-only plan contains no imported resources.")
    import_ids = set()
    addresses = set()
    pairs = set()
    for item in changes:
        if (
            not isinstance(item, dict)
            or item.get("mode") != "managed"
            or item.get("type") != "cloudflare_dns_record"
            or item.get("provider_name") not in CLOUDFLARE_PROVIDERS
        ):
            raise PolicyError("Import-only plan contains an unknown or non-DNS resource.")
        change = item.get("change")
        if not isinstance(change, dict) or change.get("actions") != ["no-op"]:
            raise PolicyError("Import-only plan contains a create, update, delete, or replacement.")
        importing = change.get("importing")
        if not isinstance(importing, dict) or not isinstance(importing.get("id"), str) or not importing["id"]:
            raise PolicyError("Import-only plan contains a resource without explicit import provenance.")
        import_id = importing["id"]
        address = item.get("address")
        if not isinstance(address, str) or not address:
            raise PolicyError("Import-only plan contains a resource without a stable address.")
        if import_id in import_ids:
            raise PolicyError("Import-only plan assigns one remote ID to multiple Terraform addresses.")
        if address in addresses:
            raise PolicyError("Import-only plan contains a duplicate Terraform resource address.")
        import_ids.add(import_id)
        addresses.add(address)
        pairs.add((address, import_id))
    if expected_imports is not None and pairs != set(expected_imports):
        raise PolicyError("Import plan does not match the complete reviewed import set.")


def check_normal(plan, expected_addresses=None, planned_creates=None, approved_retirements=None):
    changes = _base_checks(plan)
    has_changes = False
    seen = set()
    created = set()
    deleted = {}
    approved_retirements = {} if approved_retirements is None else approved_retirements
    if not isinstance(approved_retirements, dict):
        raise PolicyError("Normal plan retirement approval is invalid.")
    for item in changes:
        if (
            not isinstance(item, dict)
            or item.get("mode") != "managed"
            or item.get("type") != "cloudflare_dns_record"
            or item.get("provider_name") not in CLOUDFLARE_PROVIDERS
        ):
            raise PolicyError("Normal plan contains an unknown or non-DNS resource.")
        change = item.get("change")
        actions = change.get("actions") if isinstance(change, dict) else None
        if not isinstance(actions, list) or not actions:
            raise PolicyError("Normal plan has a missing or invalid action list.")
        if isinstance(change, dict) and change.get("importing") is not None:
            raise PolicyError("Normal plan contains an import; use the separate import-only stage.")
        if actions not in (["no-op"], ["create"], ["update"], ["delete"]):
            raise PolicyError("Normal plan contains a delete, replacement, or unsupported action.")
        if actions != ["no-op"]:
            has_changes = True
        address = item.get("address")
        if not isinstance(address, str) or address in seen:
            raise PolicyError("Normal plan has a missing or duplicate resource address.")
        seen.add(address)
        if actions == ["create"]:
            created.add(address)
        elif actions == ["delete"]:
            deleted[address] = change
    if expected_addresses is not None and not seen.issubset(set(expected_addresses)):
        raise PolicyError("Normal plan contains an unreviewed DNS address.")
    if planned_creates is not None and created != set(planned_creates):
        raise PolicyError("Normal create actions differ from reviewed planned creates.")
    if approved_retirements:
        if not isinstance(approved_retirements, dict) or not approved_retirements:
            raise PolicyError("Normal plan retirement approval is invalid.")
        expected_deletes = {}
        for record_id, retirement in approved_retirements.items():
            if (not isinstance(record_id, str) or not isinstance(retirement, dict)
                    or set(retirement) != {"address", "before", "provider_before"}
                    or not isinstance(retirement.get("address"), str)
                    or not isinstance(retirement.get("before"), dict)
                    or not isinstance(retirement.get("provider_before"), dict)):
                raise PolicyError("Normal plan retirement approval is malformed.")
            address = retirement["address"]
            if address in expected_deletes:
                raise PolicyError("Normal plan retirement addresses are duplicated.")
            expected_deletes[address] = retirement
        if set(deleted) != set(expected_deletes):
            raise PolicyError("Normal plan does not contain the complete exact retirement delete set.")
        if has_changes and (len(deleted) != len(changes) - sum(
                1 for item in changes if item.get("change", {}).get("actions") == ["no-op"])):
            raise PolicyError("Retirement plan contains changes outside the exact delete set.")
        for address, retirement in expected_deletes.items():
            change = deleted[address]
            before = change.get("before")
            if (not isinstance(before, dict) or change.get("after") is not None
                    or any(key not in before or before[key] != value
                           for key, value in retirement["provider_before"].items())):
                raise PolicyError("Retirement delete does not match its reviewed before-values.")
    elif deleted:
        raise PolicyError("Normal plan contains a delete without active retirement approval.")
    if plan.get("applyable") is False and has_changes:
        raise PolicyError("Normal plan has changes but is marked not applyable.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("import-only", "normal"))
    parser.add_argument("plan_json")
    args = parser.parse_args(argv)
    try:
        plan = _load(args.plan_json)
        (check_import_only if args.kind == "import-only" else check_normal)(plan)
    except PolicyError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    print("Terraform {} plan policy passed.".format(args.kind))
    return 0


if __name__ == "__main__":
    sys.exit(main())
