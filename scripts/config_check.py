"""Validate reviewed DNS config against its explicit ownership partition."""

import hashlib
import json
import re
import sys
from pathlib import Path

from scripts.cloudflare_dns import (DATA_FIELDS, SETTING_FIELDS, SUPPORTED_TYPES, SafeError,
                                    _ensure_private_dir, _atomic_private_write)


# Exact record IDs whose deletion a reviewed change has approved, mapped to their API and provider settings.
# Empty means no retirement is approved; approving one is a reviewed code change that adds its pin here.
RETIREMENT_SETTINGS = {}

LABEL = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,127}$")
IMPORT_TARGET = re.compile(r"^cloudflare_dns_record\.[A-Za-z_][A-Za-z0-9_-]{0,127}$")
RESOURCE_FIELDS = {"zone_id", "name", "type", "ttl", "content", "proxied", "priority", "comment", "tags",
                   "settings", "data", "private_routing", "lifecycle"}
TEMPLATE_OPENERS = (("$" + "{", "$$" + "{"), ("%" + "{", "%%" + "{"))


def _is_template(value):
    """True when OpenTofu would evaluate any string in the value instead of reading it as a literal."""
    if isinstance(value, str):
        return any(opener in value.replace(escaped, "") for opener, escaped in TEMPLATE_OPENERS)
    if isinstance(value, dict):
        return any(_is_template(key) or _is_template(item) for key, item in value.items())
    if isinstance(value, list):
        return any(_is_template(item) for item in value)
    return False


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def validate_strict_source(document):
    """Reject anything that is not plain DNS record data before OpenTofu ever parses it.

    The sealed source is opaque in a pull request, so nothing but `cloudflare_dns_record` resources and
    their import blocks may reach a privileged OpenTofu run: no providers, data sources, locals or templates.
    """
    error = SafeError("DNS source contains something other than plain DNS records and imports.")
    if not isinstance(document, dict) or set(document) != {"resource", "import"}:
        raise error
    resource, imports = document["resource"], document["import"]
    if (not isinstance(resource, dict) or set(resource) != {"cloudflare_dns_record"}
            or not isinstance(resource["cloudflare_dns_record"], dict) or not isinstance(imports, list)
            or _is_template(document)):
        raise error
    for item in imports:
        # `to` is parsed as an address expression, so it must be nothing but a record address.
        if (not isinstance(item, dict) or set(item) != {"id", "to"} or not isinstance(item["id"], str)
                or not isinstance(item["to"], str) or not IMPORT_TARGET.fullmatch(item["to"])):
            raise error
    for label, attrs in resource["cloudflare_dns_record"].items():
        if (not isinstance(label, str) or not LABEL.fullmatch(label) or not isinstance(attrs, dict)
                or set(attrs) - RESOURCE_FIELDS or attrs.get("lifecycle") != {"prevent_destroy": True}
                or attrs.get("type") not in SUPPORTED_TYPES
                or not all(isinstance(attrs.get(field), str) and attrs[field] for field in ("zone_id", "name"))
                or not _is_int(attrs.get("ttl"))
                or not all(isinstance(attrs[field], str) for field in ("content", "comment") if field in attrs)
                or not all(isinstance(attrs[field], bool) for field in ("proxied", "private_routing") if field in attrs)
                or ("priority" in attrs and not _is_int(attrs["priority"]))):
            raise error
        tags, settings, data = attrs.get("tags", []), attrs.get("settings", {}), attrs.get("data", {})
        if (not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags)
                or not isinstance(settings, dict) or set(settings) - SETTING_FIELDS
                or not all(value is None or isinstance(value, bool) for value in settings.values())
                or not isinstance(data, dict) or set(data) - DATA_FIELDS
                or not all(value is None or isinstance(value, (str, int, float)) for value in data.values())):
            raise error


def validate_config(document, manifest):
    if not isinstance(document, dict) or not isinstance(manifest, dict) or manifest.get("format_version") != 1:
        raise SafeError("DNS source or ownership manifest format is invalid.")
    validate_strict_source(document)
    entries = manifest.get("records")
    resource_block = document.get("resource", {}).get("cloudflare_dns_record") if isinstance(document.get("resource"), dict) else None
    imports = document.get("import")
    if (not isinstance(entries, dict) or not isinstance(manifest.get("inventory_ids"), list)
            or set(manifest["inventory_ids"]) != set(entries)
            or len(manifest["inventory_ids"]) != len(entries)
            or not isinstance(resource_block, dict) or not isinstance(imports, list)):
        raise SafeError("DNS source must contain explicit resource and import inventories.")
    ordinary = {key: item for key, item in entries.items() if isinstance(item, dict) and item.get("disposition") == "ordinary_dns"}
    external = {key: item for key, item in entries.items() if isinstance(item, dict) and item.get("disposition") == "external_service"}
    retiring = {key: item for key, item in entries.items() if isinstance(item, dict) and item.get("disposition") == "approved_retirement"}
    planned = manifest.get("planned_creates", {})
    retirements = manifest.get("retirements")
    retirement_status = manifest.get("retirement_status")
    if not isinstance(planned, dict):
        raise SafeError("Reviewed planned creates must be an address mapping.")
    if len(ordinary) + len(external) + len(retiring) != len(entries) or not ordinary:
        raise SafeError("Ownership manifest has unresolved or invalid entries.")
    retirement_records = {}
    if retirements is not None:
        if (not isinstance(retirements, dict) or set(retirements) != {"format_version", "records"}
                or retirements.get("format_version") != 1 or not isinstance(retirements.get("records"), dict)
                or retirement_status not in (None, "completed")):
            raise SafeError("Reviewed retirement manifest is invalid.")
        retirement_records = retirements["records"]
        if not retirement_records:
            raise SafeError("Reviewed retirement manifest is empty.")
        if set(retirement_records) != set(RETIREMENT_SETTINGS):
            raise SafeError("Reviewed retirement set differs from the exact approved record IDs.")
        for record_id, retirement in retirement_records.items():
            entry = entries.get(record_id)
            if (not isinstance(record_id, str) or not isinstance(retirement, dict)
                    or set(retirement) != {"address", "before", "provider_before"}
                    or not isinstance(retirement.get("address"), str)
                    or not isinstance(retirement.get("before"), dict)
                    or not isinstance(retirement.get("provider_before"), dict)):
                raise SafeError("Retirement identity or before-values differ from ownership records.")
            before = retirement["before"]
            provider_before = retirement["provider_before"]
            expected_api_settings, expected_provider_settings = RETIREMENT_SETTINGS[record_id]
            if (before.get("id") != record_id.partition("/")[2]
                    or before.get("zone_id") != record_id.partition("/")[0]
                    or set(before) != set(provider_before)
                    or any(before[key] != provider_before[key] for key in before if key != "settings")
                    or before.get("settings") != expected_api_settings
                    or provider_before.get("settings") != expected_provider_settings
                    or retirement["address"] in {item.get("address") for item in ordinary.values()}):
                raise SafeError("Retirement identity or address is not exact.")
            if retirement_status != "completed" and (
                    not isinstance(entry, dict) or entry.get("disposition") != "approved_retirement"
                    or entry.get("expected_type") != before.get("type")
                    or entry.get("address") != retirement["address"]):
                raise SafeError("Retirement identity or before-values differ from ownership records.")
        if retirement_status == "completed":
            if retiring or set(manifest["inventory_ids"]) & set(retirement_records):
                raise SafeError("Completed retirements remain in the active inventory or configuration.")
        elif set(retiring) != set(retirement_records):
            raise SafeError("Approved retirements do not match the complete ownership inventory.")
        elif any(retiring[key].get("address") != retirement_records[key]["address"] for key in retiring):
            raise SafeError("Approved retirement addresses do not match ownership records.")
    elif retiring or retirement_status is not None:
        raise SafeError("Retirement ownership requires an explicit reviewed retirement manifest.")
    addresses = set()
    identities = set()
    for label, attrs in resource_block.items():
        if not isinstance(label, str) or not isinstance(attrs, dict):
            raise SafeError("DNS resource source contains an invalid entry.")
        address = "cloudflare_dns_record.{}".format(label)
        owned = next((key for key, value in ordinary.items() if value.get("address") == address), None)
        planned_entry = planned.get(address)
        if (owned is None and not isinstance(planned_entry, dict)) or owned in identities:
            raise SafeError("DNS resources do not map one-to-one to ordinary ownership entries.")
        if (not isinstance(attrs.get("zone_id"), str) or not attrs["zone_id"]
                or not isinstance(attrs.get("type"), str)
                or (ordinary[owned].get("expected_type") if owned else planned_entry.get("expected_type")) != attrs["type"]
                or (planned_entry is not None and (set(planned_entry) != {"zone_id", "expected_type"}
                    or planned_entry.get("zone_id") != attrs["zone_id"]))):
            raise SafeError("DNS resource source omits a stable zone or record type.")
        if owned:
            identities.add(owned)
        addresses.add(address)
    ordinary_addresses = {value.get("address") for value in ordinary.values() if isinstance(value.get("address"), str)}
    if (identities != set(ordinary) or len(ordinary_addresses) != len(ordinary)
            or set(planned) & ordinary_addresses or set(planned) != addresses - ordinary_addresses):
        raise SafeError("Ordinary ownership manifest and DNS resources are not a complete match.")
    import_ids = set()
    import_addresses = set()
    for item in imports:
        if not isinstance(item, dict) or set(item) != {"id", "to"}:
            raise SafeError("DNS import source contains an invalid entry.")
        record_id, address = item["id"], item["to"]
        if not isinstance(record_id, str) or not isinstance(address, str) or address not in addresses:
            raise SafeError("DNS import does not target a declared ordinary resource.")
        if record_id in import_ids or address in import_addresses:
            raise SafeError("DNS import source contains duplicate record IDs or addresses.")
        zone_id, _, raw_id = record_id.partition("/")
        owner_key = next((key for key, value in ordinary.items() if value.get("address") == address), None)
        target_label = address.rpartition(".")[2]
        if (not owner_key or owner_key != record_id or owner_key != "{}/{}".format(zone_id, raw_id)
                or target_label not in resource_block or resource_block[target_label].get("zone_id") != zone_id):
            raise SafeError("DNS import ID does not match its ownership key.")
        import_ids.add(record_id)
        import_addresses.add(address)
    if import_addresses != ordinary_addresses:
        raise SafeError("Import source does not cover every existing ordinary DNS resource exactly once.")
    return {"resource_addresses": sorted(addresses), "import_ids": sorted(import_ids),
            "external_count": len(external), "retirement_count": len(retirement_records) if retirement_status != "completed" else 0,
            "scope_sha256": hashlib.sha256(
                json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()}


def prepare(source_path, manifest_path, mode, output_path):
    if mode not in ("import-only", "normal"):
        raise SafeError("Plan mode must be import-only or normal.")
    try:
        document = json.loads(Path(source_path).read_text(encoding="utf-8"))
        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise SafeError("Private DNS source or ownership manifest is unreadable.")
    summary = validate_config(document, manifest)
    if mode == "normal":
        document = dict(document)
        document.pop("import", None)
    _atomic_private_write(Path(output_path), json.dumps(document, indent=2, sort_keys=True) + "\n")
    return summary


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("usage: config_check.py SOURCE MANIFEST MODE OUTPUT")
    try:
        summary = prepare(*sys.argv[1:])
    except SafeError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        raise SystemExit(2)
    print("DNS source validated: {} resource(s), {} external owner(s), scope sha256 {}.".format(
        len(summary["resource_addresses"]), summary["external_count"], summary["scope_sha256"]))
