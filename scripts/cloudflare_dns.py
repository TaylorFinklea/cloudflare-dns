#!/usr/bin/env python3
"""Read-only Cloudflare inventory and private Terraform JSON preparation."""

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


API_ROOT = "https://api.cloudflare.com/client/v4"
PAGE_SIZE = 50
SUPPORTED_TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "CAA", "SRV", "SVCB"}
RECORD_FIELDS = {
    "id", "zone_id", "name", "type", "content", "ttl", "proxied", "priority",
    "comment", "tags", "settings", "data", "private_routing", "proxiable", "meta",
    "created_on", "modified_on", "comment_modified_on", "tags_modified_on",
}
READ_ONLY_FIELDS = {
    "id", "zone_id", "proxiable", "meta", "created_on", "modified_on",
    "comment_modified_on", "tags_modified_on",
}
DATA_FIELDS = {
    "algorithm", "altitude", "certificate", "digest", "digest_type", "fingerprint",
    "flags", "key_tag", "lat_degrees", "lat_direction", "lat_minutes", "lat_seconds",
    "long_degrees", "long_direction", "long_minutes", "long_seconds", "matching_type",
    "order", "port", "precision_horz", "precision_vert", "preference", "priority",
    "protocol", "public_key", "regex", "replacement", "selector", "service", "size",
    "tag", "target", "type", "usage", "value", "weight",
}
DATA_STRING_FIELDS = {
    "certificate", "digest", "fingerprint", "lat_direction", "long_direction",
    "public_key", "regex", "replacement", "service", "tag", "target", "value",
}
DATA_NUMBER_FIELDS = DATA_FIELDS - DATA_STRING_FIELDS - {"flags"}
SETTING_FIELDS = {"flatten_cname", "ipv4_only", "ipv6_only"}


class SafeError(Exception):
    """An error whose message is safe to display in CI logs."""


def _recognized_external_metadata(meta):
    if not isinstance(meta, dict):
        return False
    if set(meta) == {"origin_worker_id", "read_only"}:
        return meta.get("read_only") is True and isinstance(meta.get("origin_worker_id"), str) and bool(meta["origin_worker_id"])
    if set(meta) == {"email_routing", "read_only"}:
        return meta.get("email_routing") is True and meta.get("read_only") is True
    if set(meta) == {"r2_bucket", "read_only"}:
        return isinstance(meta.get("r2_bucket"), str) and bool(meta["r2_bucket"]) and meta.get("read_only") is True
    return False


def _request_json(url, token):
    request = urllib.request.Request(
        url,
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raise SafeError("Cloudflare API request failed (HTTP {}).".format(exc.code))
    except (urllib.error.URLError, TimeoutError, OSError):
        raise SafeError("Cloudflare API request failed; connection details were suppressed.")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SafeError("Cloudflare API returned an invalid JSON response.")
    if not isinstance(body, dict) or body.get("success") is not True:
        raise SafeError("Cloudflare API reported an unsuccessful request; response details were suppressed.")
    result = body.get("result")
    if not isinstance(result, list):
        raise SafeError("Cloudflare API response did not contain a result list.")
    return result, body.get("result_info")


def _get_all(endpoint, token):
    items = []
    page = 1
    total_pages = None
    total_count = None
    while True:
        query = urllib.parse.urlencode({"per_page": PAGE_SIZE, "page": page})
        result, info = _request_json(API_ROOT + endpoint + "?" + query, token)
        if not isinstance(info, dict):
            raise SafeError("Cloudflare API omitted pagination metadata; inventory completeness is unknown.")
        if len(result) > PAGE_SIZE:
            raise SafeError("Cloudflare API returned more results than the requested page size.")
        required_pagination_fields = {"page", "per_page", "count", "total_count", "total_pages"}
        if not required_pagination_fields.issubset(info):
            raise SafeError("Cloudflare API returned incomplete pagination metadata.")
        items.extend(result)
        reported_page = info.get("page")
        page_count = info.get("total_pages")
        reported_per_page = info.get("per_page")
        reported_count = info.get("count")
        item_count = info.get("total_count")
        if not isinstance(reported_page, int) or isinstance(reported_page, bool) or reported_page != page:
            raise SafeError("Cloudflare API returned inconsistent pagination metadata.")
        if not isinstance(page_count, int) or isinstance(page_count, bool) or page_count < 0:
            raise SafeError("Cloudflare API returned invalid pagination metadata.")
        if not isinstance(reported_per_page, int) or isinstance(reported_per_page, bool) or reported_per_page != PAGE_SIZE:
            raise SafeError("Cloudflare API returned an unexpected pagination page size.")
        if not isinstance(reported_count, int) or isinstance(reported_count, bool) or reported_count != len(result):
            raise SafeError("Cloudflare API returned an inconsistent page result count.")
        if total_pages is not None and total_pages != page_count:
            raise SafeError("Cloudflare API pagination changed during inventory.")
        total_pages = page_count
        if not isinstance(item_count, int) or isinstance(item_count, bool) or item_count < 0:
            raise SafeError("Cloudflare API returned invalid pagination metadata.")
        if total_count is not None and total_count != item_count:
            raise SafeError("Cloudflare API inventory count changed during pagination.")
        total_count = item_count
        if total_pages is not None:
            if total_pages == 0:
                if page != 1 or result or items or total_count not in (None, 0):
                    raise SafeError("Cloudflare API pagination metadata conflicts with returned results.")
                break
            if page > total_pages:
                raise SafeError("Cloudflare API returned results beyond its stated page count.")
            if page < total_pages and not result:
                raise SafeError("Cloudflare API returned an empty page before the stated last page.")
            if page == total_pages:
                break
        page += 1
        if page > 100000:
            raise SafeError("Cloudflare API pagination exceeded the safety limit.")
    if total_count is not None and len(items) != total_count:
        raise SafeError("Cloudflare API returned an incomplete inventory page sequence.")
    return items


def collect_inventory(token):
    zones = _get_all("/zones", token)
    snapshot_zones = []
    seen_zone_ids = set()
    seen_record_ids = set()
    for zone in zones:
        if not isinstance(zone, dict):
            raise SafeError("Cloudflare API returned an invalid zone entry.")
        zone_id = zone.get("id")
        zone_name = zone.get("name")
        account = zone.get("account")
        account_id = account.get("id") if isinstance(account, dict) else None
        status = zone.get("status")
        if (not isinstance(zone_id, str) or not zone_id or not isinstance(zone_name, str) or not zone_name
                or not isinstance(account_id, str) or not account_id or not isinstance(status, str) or not status):
            raise SafeError("Cloudflare API returned a zone without an identifier or name.")
        if zone_id in seen_zone_ids:
            raise SafeError("Cloudflare API returned a duplicate zone identifier.")
        seen_zone_ids.add(zone_id)
        records = _get_all("/zones/{}/dns_records".format(urllib.parse.quote(zone_id, safe="")), token)
        for record in records:
            if not isinstance(record, dict) or record.get("zone_id", zone_id) != zone_id:
                raise SafeError("Cloudflare API returned an invalid DNS record entry.")
            record_id = record.get("id")
            if not isinstance(record_id, str) or not record_id:
                raise SafeError("Cloudflare API returned a DNS record without an identifier.")
            identity = (zone_id, record_id)
            if identity in seen_record_ids:
                raise SafeError("Cloudflare API returned a duplicate DNS record identifier.")
            seen_record_ids.add(identity)
        snapshot_zones.append({"id": zone_id, "name": zone_name, "account_id": account_id, "status": status, "records": records})
    return {
        "format_version": 1,
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "zones": snapshot_zones,
    }


def _ensure_private_dir(path):
    if path.is_symlink():
        raise SafeError("Private output path must not be a symlink.")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise SafeError("Private output path must not be a symlink.")
    os.chmod(path, 0o700)
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise SafeError("Private output directory permissions could not be restricted.")


def _atomic_private_write(path, content):
    if not isinstance(content, (str, bytes)):
        raise TypeError("Private output content must be text or bytes.")
    _ensure_private_dir(path.parent)
    fd, temp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb" if isinstance(content, bytes) else "w",
                       **({} if isinstance(content, bytes) else {"encoding": "utf-8"})) as out:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp_name, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _slug(value):
    value = value.lower().replace("*", "wildcard")
    value = re.sub(r"[^a-z0-9]+", "_", value).strip("_")
    return value[:40] or "record"


def _terraform_literal(value):
    if isinstance(value, str):
        return value.replace("${", "$${").replace("%{", "%%{")
    if isinstance(value, list):
        return [_terraform_literal(item) for item in value]
    if isinstance(value, dict):
        return {key: _terraform_literal(item) for key, item in value.items()}
    return value


def _validate_record(zone, record):
    unknown = set(record) - RECORD_FIELDS
    if unknown:
        raise SafeError("Unsupported DNS record field(s): {}.".format(", ".join(sorted(unknown))))
    if record.get("type") not in SUPPORTED_TYPES:
        raise SafeError("Unsupported DNS record type; resolve it explicitly before adoption.")
    for field in ("id", "name", "type"):
        if not isinstance(record.get(field), str) or not record[field]:
            raise SafeError("DNS record is missing a required identity field.")
    if record.get("zone_id", zone["id"]) != zone["id"]:
        raise SafeError("DNS record zone identifier does not match its inventory zone.")
    if not isinstance(record.get("ttl"), int) or isinstance(record.get("ttl"), bool):
        raise SafeError("DNS record TTL is missing or invalid.")
    if "content" in record and record["content"] is not None and not isinstance(record["content"], str):
        raise SafeError("DNS record content is not a string.")
    data = record.get("data")
    has_content = isinstance(record.get("content"), str)
    has_data = isinstance(data, dict) and bool(data)
    if has_content and has_data:
        raise SafeError("DNS record has both content and structured data, which the pinned provider cannot represent together.")
    if not has_content and not has_data:
        raise SafeError("DNS record has neither content nor supported data fields.")
    for field in ("proxied", "private_routing"):
        if field in record and not isinstance(record[field], bool):
            raise SafeError("DNS record {} field is invalid.".format(field))
    if "priority" in record and (not isinstance(record["priority"], int) or isinstance(record["priority"], bool)):
        raise SafeError("DNS record priority is invalid.")
    if "comment" in record and record["comment"] is not None and not isinstance(record["comment"], str):
        raise SafeError("DNS record comment is invalid.")
    if "tags" in record and (not isinstance(record["tags"], list) or not all(isinstance(t, str) for t in record["tags"])):
        raise SafeError("DNS record tags are invalid.")
    if "settings" in record:
        settings = record["settings"]
        if not isinstance(settings, dict) or set(settings) - SETTING_FIELDS:
            raise SafeError("DNS record contains unsupported settings; resolve them explicitly.")
        if not all(isinstance(value, bool) for value in settings.values()):
            raise SafeError("DNS record settings contain an invalid value.")
    if data is not None:
        if not isinstance(data, dict) or set(data) - DATA_FIELDS:
            raise SafeError("DNS record contains unsupported nested data; resolve it explicitly.")
        for key, value in data.items():
            if value is not None and not isinstance(value, (str, int, float, bool)):
                raise SafeError("DNS record nested data has an unsupported value shape.")
            if value is None:
                continue
            if key in DATA_STRING_FIELDS and not isinstance(value, str):
                raise SafeError("DNS record nested data contains a non-string value.")
            if key in DATA_NUMBER_FIELDS and (not isinstance(value, (int, float)) or isinstance(value, bool)):
                raise SafeError("DNS record nested data contains a non-numeric value.")
            if key == "flags" and not isinstance(value, (str, int, bool)):
                raise SafeError("DNS record flags have an unsupported value shape.")
    meta = record.get("meta")
    if meta not in (None, {}, ""):
        if not isinstance(meta, dict) or set(meta) - {"origin_worker_id", "read_only"}:
            raise SafeError("Record has unknown Cloudflare metadata; resolve it explicitly.")
        if meta.get("read_only") is True or meta.get("origin_worker_id") not in (None, ""):
            raise SafeError("Record is Cloudflare-managed or read-only; resolve it explicitly.")
        if "read_only" in meta and not isinstance(meta["read_only"], bool):
            raise SafeError("Record metadata contains an invalid read-only marker.")
        if "origin_worker_id" in meta and meta["origin_worker_id"] is not None and not isinstance(meta["origin_worker_id"], str):
            raise SafeError("Record metadata contains an invalid Worker identifier.")
    return {key for key in record if key not in READ_ONLY_FIELDS}


def _ownership_dispositions(snapshot, manifest):
    if not isinstance(manifest, dict) or manifest.get("format_version") != 1:
        raise SafeError("An explicit record ownership manifest is required.")
    entries = manifest.get("records")
    if not isinstance(entries, dict) or not isinstance(manifest.get("inventory_ids"), list):
        raise SafeError("Ownership manifest records must be an object keyed by zone/record ID.")
    inventory = {}
    for zone in snapshot["zones"]:
        for record in zone.get("records", []):
            key = "{}/{}".format(zone["id"], record.get("id"))
            if key in inventory:
                raise SafeError("Inventory contains a duplicate zone/record identity.")
            inventory[key] = (zone, record)
    if set(entries) != set(inventory) or set(manifest["inventory_ids"]) != set(inventory) or len(manifest["inventory_ids"]) != len(inventory):
        raise SafeError("Ownership manifest does not account for every inventory record exactly once.")
    dispositions = {}
    for key, item in entries.items():
        if not isinstance(item, dict):
            raise SafeError("Ownership manifest contains an invalid record disposition.")
        disposition = item.get("disposition")
        if disposition == "ordinary_dns":
            if set(item) != {"disposition", "expected_type"}:
                raise SafeError("Ordinary DNS disposition must specify only its expected record type.")
            zone, record = inventory[key]
            if zone.get("status", "active") != "active":
                raise SafeError("A non-active zone record cannot be adopted as ordinary DNS.")
            if item.get("expected_type") != record.get("type"):
                raise SafeError("Ownership manifest record type does not match the inventory.")
            meta = record.get("meta")
            if isinstance(meta, dict) and (meta.get("read_only") is True or meta.get("origin_worker_id") not in (None, "")):
                raise SafeError("A managed or read-only record cannot be assigned to ordinary DNS ownership.")
            dispositions[key] = "ordinary_dns"
        elif disposition == "external_service":
            if set(item) != {"disposition", "expected_type", "expected_metadata", "owner", "reason"}:
                raise SafeError("External service disposition is missing its exact ownership evidence.")
            zone, record = inventory[key]
            meta = record.get("meta")
            moved_empty_metadata = zone.get("status") == "moved" and meta in (None, {})
            if (
                item.get("expected_type") != record.get("type")
                or (item.get("expected_metadata") is not None and not isinstance(item.get("expected_metadata"), dict))
                or item.get("expected_metadata") != meta
                or not (_recognized_external_metadata(meta) or moved_empty_metadata)
                or not isinstance(item.get("owner"), str)
                or not item["owner"].strip()
                or not isinstance(item.get("reason"), str)
                or not item["reason"].strip()
            ):
                raise SafeError("External service ownership evidence does not match the exact record metadata.")
            dispositions[key] = "external_service"
        else:
            raise SafeError("Every inventory record needs an explicit ordinary_dns or external_service disposition.")
    return dispositions


def build_terraform(snapshot, ownership_manifest=None):
    if not isinstance(snapshot, dict) or snapshot.get("format_version") != 1 or not isinstance(snapshot.get("zones"), list):
        raise SafeError("Inventory snapshot format is not supported.")
    dispositions = _ownership_dispositions(snapshot, ownership_manifest)
    resources = {}
    imports = []
    labels_seen = set()
    zone_ids_seen = set()
    record_count = 0
    for zone in snapshot["zones"]:
        if not isinstance(zone, dict) or not isinstance(zone.get("id"), str) or not isinstance(zone.get("name"), str):
            raise SafeError("Inventory snapshot contains an invalid zone.")
        if zone["id"] in zone_ids_seen:
            raise SafeError("Inventory snapshot contains a duplicate zone identifier.")
        zone_ids_seen.add(zone["id"])
        records = zone.get("records")
        if not isinstance(records, list):
            raise SafeError("Inventory snapshot contains an invalid record collection.")
        for record in records:
            if not isinstance(record, dict):
                raise SafeError("Inventory snapshot contains an invalid DNS record.")
            identity = "{}/{}".format(zone["id"], record.get("id"))
            if dispositions[identity] == "external_service":
                # The full inventory was matched and its external ownership evidence checked.
                continue
            _validate_record(zone, record)
            record_count += 1
            stable_input = "{}/{}".format(zone["id"], record["id"])
            digest = hashlib.sha256(stable_input.encode("utf-8")).hexdigest()[:12]
            label = "dns_{}_{}".format(_slug(record["id"]), digest)
            if label in labels_seen:
                raise SafeError("Generated Terraform resource label collision; resolve it explicitly.")
            labels_seen.add(label)
            attributes = {"zone_id": zone["id"], "name": record["name"], "type": record["type"], "ttl": record["ttl"]}
            for field in ("content", "proxied", "priority", "comment", "tags", "settings", "data", "private_routing"):
                if field in record and record[field] is not None and not (field == "data" and not record[field]):
                    attributes[field] = record[field]
            attributes["lifecycle"] = {"prevent_destroy": True}
            resources[label] = _terraform_literal(attributes)
            imports.append({
                "id": "{}/{}".format(zone["id"], record["id"]),
                "to": "cloudflare_dns_record.{}".format(label),
            })
    if record_count == 0:
        raise SafeError("Inventory contains no DNS records; no Terraform adoption files were generated.")
    document = {
        "import": imports,
        "resource": {"cloudflare_dns_record": resources},
    }
    return document, record_count


def inventory_command(args):
    token = os.environ.get("CLOUDFLARE_API_TOKEN")
    if not token:
        raise SafeError("Set CLOUDFLARE_API_TOKEN in the environment before inventory.")
    private_dir = Path(args.private_dir)
    snapshot = collect_inventory(token)
    out = private_dir / "inventory.json"
    _atomic_private_write(out, json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
    zone_count = len(snapshot["zones"])
    record_count = sum(len(zone["records"]) for zone in snapshot["zones"])
    print("Saved private inventory: {} zone(s), {} DNS record(s).".format(zone_count, record_count))


def generate_command(args):
    private_dir = Path(args.private_dir)
    try:
        snapshot = json.loads((private_dir / "inventory.json").read_text(encoding="utf-8"))
        ownership = json.loads((private_dir / "ownership.json").read_text(encoding="utf-8"))
    except OSError:
        raise SafeError("No readable inventory snapshot exists in the private directory.")
    except json.JSONDecodeError:
        raise SafeError("Inventory or ownership manifest is not valid JSON.")
    document, count = build_terraform(snapshot, ownership)
    for imported in document["import"]:
        entry = ownership["records"].get(imported["id"])
        if not isinstance(entry, dict) or entry.get("disposition") != "ordinary_dns":
            raise SafeError("Generated import has no matching ordinary DNS ownership entry.")
        if "address" in entry and entry["address"] != imported["to"]:
            raise SafeError("Ownership manifest Terraform address differs from generated configuration.")
        entry["address"] = imported["to"]
    target = private_dir / "generated.tf.json"
    _atomic_private_write(target, json.dumps(document, indent=2, sort_keys=True) + "\n")
    ownership_target = private_dir / "generated-ownership.json"
    _atomic_private_write(ownership_target, json.dumps(ownership, indent=2, sort_keys=True) + "\n")
    print("Generated private Terraform JSON for {} imported DNS record(s).".format(count))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-dir", default=".private", help=argparse.SUPPRESS)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("inventory", help="Read all zones and DNS records using GET requests only.")
    subparsers.add_parser("generate", help="Generate reviewed import-only Terraform JSON using a complete private ownership manifest.")
    args = parser.parse_args(argv)
    try:
        if args.command == "inventory":
            inventory_command(args)
        else:
            generate_command(args)
    except SafeError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
