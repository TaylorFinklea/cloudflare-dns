"""Private Cloudflare R2 state identity and immutable recovery snapshots."""

import hashlib
import json
import os
import re
from datetime import datetime, timezone

from scripts import settings


class StateError(Exception):
    pass


SAFE_LABEL = re.compile(r"^[0-9a-f]{64}$")


def state_identity(client, bucket, key=None, allow_missing=False):
    key = settings.state_key() if key is None else key
    try:
        response = client.get_object(Bucket=bucket, Key=key)
    except Exception as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code")
        if code in ("NoSuchKey", "404", "NotFound") and allow_missing:
            return {"exists": False, "etag": None, "sha256": None, "lineage": None, "serial": None}
        if code in ("NoSuchKey", "404", "NotFound"):
            raise StateError("Production state is missing; normal plans and applies are blocked.")
        raise StateError("Could not read R2 state identity; response details were suppressed.")
    try:
        raw = response["Body"].read()
        body = json.loads(raw.decode("utf-8"))
        lineage, serial = body.get("lineage"), body.get("serial")
        if not isinstance(lineage, str) or not lineage or not isinstance(serial, int) or isinstance(serial, bool) or serial < 0:
            raise ValueError("invalid state identity")
        etag = response.get("ETag")
        if not isinstance(etag, str) or not etag:
            raise ValueError("missing object etag")
        return {"exists": True, "etag": etag, "sha256": hashlib.sha256(raw).hexdigest(),
                "lineage": lineage, "serial": serial}
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError, AttributeError, ValueError):
        raise StateError("R2 state object is not a valid Terraform/OpenTofu state file.")


def require_same_state(expected, actual):
    fields = ("exists", "etag", "sha256", "lineage", "serial")
    if not isinstance(expected, dict) or any(expected.get(field) != actual.get(field) for field in fields):
        raise StateError("R2 state changed after plan approval; create a new plan.")


def save_immutable_snapshot(client, bucket, identity, raw_state, stage, timestamp=None):
    if stage not in ("pre", "post") or not isinstance(raw_state, bytes) or not raw_state:
        raise StateError("State recovery snapshot input is invalid.")
    digest = hashlib.sha256(raw_state).hexdigest()
    if not SAFE_LABEL.fullmatch(digest):
        raise StateError("State recovery snapshot digest is invalid.")
    if hashlib.sha256(raw_state).hexdigest() != identity.get("sha256"):
        raise StateError("State bytes differ from the verified R2 state identity.")
    moment = (timestamp or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    target = "history/{}-{}-{}.tfstate".format(moment, stage, digest)
    try:
        client.put_object(Bucket=bucket, Key=target, Body=raw_state, IfNoneMatch="*")
    except Exception:
        raise StateError("Could not create an immutable R2 state recovery snapshot.")
    return {"key": target, "sha256": digest, "lineage": identity.get("lineage"), "serial": identity.get("serial")}


def from_environment(client_factory, environment=None):
    env = os.environ if environment is None else environment
    required = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "R2_ACCOUNT_ID", "R2_STATE_BUCKET")
    if any(not env.get(key) for key in required):
        raise StateError("Required R2 state credentials or target are missing.")
    endpoint = "https://{}.r2.cloudflarestorage.com".format(env["R2_ACCOUNT_ID"])
    return client_factory(endpoint), env["R2_STATE_BUCKET"]
