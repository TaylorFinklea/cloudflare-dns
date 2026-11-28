"""Reconcile a complete fresh Cloudflare inventory to the reviewed account/zone scope."""

from scripts.cloudflare_dns import SafeError, _validate_record


def validate_scope(snapshot, scope):
    if not isinstance(snapshot, dict) or snapshot.get("format_version") != 1:
        raise SafeError("Fresh Cloudflare inventory format is invalid.")
    if not isinstance(scope, dict) or scope.get("format_version") != 1 or scope.get("scope_complete") is not True:
        raise SafeError("Reviewed account/zone scope is missing or incomplete.")
    account_id = scope.get("account_id")
    expected = scope.get("zones")
    observed = snapshot.get("zones")
    if not isinstance(account_id, str) or not account_id or not isinstance(expected, list) or not isinstance(observed, list):
        raise SafeError("Reviewed account/zone scope is malformed.")
    if not expected:
        raise SafeError("Reviewed complete scope contains no zones.")
    expected_by_id = {}
    for item in expected:
        if (not isinstance(item, dict) or set(item) - {"id", "name", "status", "disposition", "reason"}
                or not all(isinstance(item.get(field), str) and item[field] for field in ("id", "name", "status"))
                or item.get("disposition") not in ("adopt", "outside_scope", "not_visible")
                or item["id"] in expected_by_id):
            raise SafeError("Reviewed zone scope contains an invalid or duplicate zone entry.")
        if item["status"] == "active" and item["disposition"] != "adopt":
            raise SafeError("An active zone cannot be silently excluded from adoption scope.")
        if item["status"] != "active" and (item["disposition"] != "outside_scope" or not item.get("reason")):
            if item["status"] != "moved" or item["disposition"] != "not_visible" or not item.get("reason"):
                raise SafeError("Every non-active zone needs an explicit outside-scope reason.")
        if item["disposition"] == "not_visible" and item["status"] != "moved":
            raise SafeError("Only an explicitly moved zone can be listed as not visible.")
        expected_by_id[item["id"]] = item
    seen = set()
    for zone in observed:
        if not isinstance(zone, dict) or zone.get("account_id") != account_id:
            raise SafeError("Fresh inventory contains a zone outside the reviewed Cloudflare account.")
        zone_id = zone.get("id")
        if zone_id not in expected_by_id or expected_by_id[zone_id]["disposition"] == "not_visible" or zone_id in seen:
            raise SafeError("Fresh inventory has an unexpected or duplicate zone.")
        reviewed = expected_by_id[zone_id]
        if any(zone.get(field) != reviewed[field] for field in ("name", "status")):
            raise SafeError("Fresh zone identity or status differs from reviewed scope.")
        seen.add(zone_id)
    required_visible = {key for key, item in expected_by_id.items() if item["disposition"] != "not_visible"}
    if seen != required_visible:
        raise SafeError("Fresh inventory omits a required active or reviewed zone.")
    return {"account_id": account_id, "zone_count": len(seen),
            "adopted_zone_count": sum(item["disposition"] == "adopt" for item in expected),
            "outside_scope_count": sum(item["disposition"] in ("outside_scope", "not_visible") for item in expected)}


def validate_record_ownership(snapshot, scope, ownership):
    """Prove every current record ID is classified and no moved-zone object is imported."""
    if not isinstance(ownership, dict) or ownership.get("format_version") != 1:
        raise SafeError("Reviewed record ownership manifest is invalid.")
    entries = ownership.get("records")
    if not isinstance(entries, dict):
        raise SafeError("Reviewed record ownership manifest is incomplete.")
    zones = {zone["id"]: zone for zone in scope["zones"]}
    actual = {}
    for zone in snapshot["zones"]:
        for record in zone.get("records", []):
            key = "{}/{}".format(zone["id"], record["id"])
            if key in actual:
                raise SafeError("Fresh inventory contains duplicate record IDs.")
            actual[key] = (zone, record)
    if set(actual) != set(entries) or set(actual) != set(ownership.get("inventory_ids", [])):
        raise SafeError("Fresh record IDs do not exactly match the complete reviewed ownership manifest.")
    for key, (zone, record) in actual.items():
        disposition = entries[key]
        if not isinstance(disposition, dict) or disposition.get("expected_type") != record.get("type"):
            raise SafeError("Fresh record type differs from its reviewed ownership entry.")
        if zone["id"] not in zones:
            raise SafeError("Fresh record belongs to a zone outside reviewed account scope.")
        zone_scope = zones[zone["id"]]
        if zone_scope["disposition"] == "outside_scope" and disposition.get("disposition") != "external_service":
            raise SafeError("A record in an outside-scope zone cannot be imported.")
        if disposition.get("disposition") == "ordinary_dns":
            _validate_record(zone, record)
        elif disposition.get("disposition") == "approved_retirement":
            _validate_record(zone, record)
            retirement = ownership.get("retirements", {}).get("records", {}).get(key)
            before = retirement.get("before") if isinstance(retirement, dict) else None
            if (zone_scope["disposition"] != "adopt" or not isinstance(before, dict)
                    or retirement.get("address") != disposition.get("address")
                    or any((zone["id"] if field == "zone_id" else record.get(field)) != value
                           for field, value in before.items())):
                raise SafeError("Fresh retirement record differs from its exact reviewed before-values.")
        if disposition.get("disposition") == "external_service" and disposition.get("expected_metadata") != record.get("meta"):
            raise SafeError("External ownership metadata differs from the fresh API snapshot.")
    return {"record_count": len(actual), "ordinary_count": sum(e["disposition"] == "ordinary_dns" for e in entries.values()),
            "retirement_count": sum(e["disposition"] == "approved_retirement" for e in entries.values()),
            "external_count": sum(e["disposition"] == "external_service" for e in entries.values())}
