"""Canonical fingerprint for a read-only Cloudflare inventory snapshot."""

import hashlib
import json


VOLATILE_FIELDS = {"generated_at", "created_on", "modified_on", "comment_modified_on", "tags_modified_on"}


def inventory_fingerprint(snapshot):
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("zones"), list):
        raise ValueError("Inventory snapshot is invalid.")
    zones = []
    seen_zones = set()
    for zone in snapshot["zones"]:
        if not isinstance(zone, dict) or not isinstance(zone.get("records"), list):
            raise ValueError("Inventory contains an invalid zone.")
        zid = zone.get("id")
        if not isinstance(zid, str) or not zid or zid in seen_zones:
            raise ValueError("Inventory has a missing or duplicate zone ID.")
        seen_zones.add(zid)
        records = []
        seen_records = set()
        for record in zone["records"]:
            rid = record.get("id") if isinstance(record, dict) else None
            if not isinstance(rid, str) or not rid or rid in seen_records:
                raise ValueError("Inventory has a missing or duplicate record ID.")
            seen_records.add(rid)
            records.append({key: value for key, value in record.items() if key not in VOLATILE_FIELDS})
        records.sort(key=lambda item: item["id"])
        zones.append({key: value for key, value in zone.items() if key not in VOLATILE_FIELDS and key != "records"} | {"records": records})
    zones.sort(key=lambda item: item["id"])
    canonical = json.dumps(zones, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()
