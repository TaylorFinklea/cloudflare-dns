"""Credential-free validation of the complete reviewed DNS source in an isolated OpenTofu root."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from scripts.cloudflare_dns import SafeError
from scripts.config_check import prepare
from scripts.scope_check import validate_scope


def check_reviewed_scope(scope, source):
    if (not isinstance(scope, dict) or not isinstance(scope.get("account_id"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", scope["account_id"])
            or not isinstance(scope.get("zones"), list)):
        raise SafeError("Reviewed account and zone scope is incomplete.")
    visible = [{"id": zone.get("id"), "name": zone.get("name"), "status": zone.get("status"),
                "account_id": scope["account_id"], "records": []}
               for zone in scope["zones"] if isinstance(zone, dict) and zone.get("disposition") != "not_visible"]
    validate_scope({"format_version": 1, "zones": visible}, scope)
    adopted = {zone["id"] for zone in scope["zones"] if zone["disposition"] == "adopt"}
    resources = source["resource"]["cloudflare_dns_record"]
    if any(attrs["zone_id"] not in adopted for attrs in resources.values()):
        raise SafeError("DNS source contains a resource outside adopted active zones.")


def run_private(command, work, name, runner=subprocess.run):
    log_path = work / name
    with open(log_path, "wb") as log:
        os.fchmod(log.fileno(), 0o600)
        try:
            result = runner(command, cwd=work, stdout=log, stderr=subprocess.STDOUT,
                            timeout=180, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise SafeError("OpenTofu source validation failed; private details were suppressed.")
    if result.returncode:
        raise SafeError("OpenTofu source validation failed; private details were suppressed.")


def validate_source(root=None, tofu="tofu", runner=subprocess.run, data_root=None):
    """`root` holds the pinned provider configuration; `data_root` (default: `root`) holds the DNS source."""
    root = Path.cwd() if root is None else Path(root)
    data = root if data_root is None else Path(data_root)
    source_path = data / "zones" / "records.tf.json"
    ownership_path = data / "ownership.json"
    scope_path = data / "account-scope.json"
    required = (source_path, ownership_path, scope_path, root / "versions.tf", root / ".terraform.lock.hcl")
    if any(not path.is_file() for path in required):
        raise SafeError("Complete reviewed DNS source and pinned provider lock are required.")
    try:
        scope = json.loads(scope_path.read_text(encoding="utf-8"))
        source = json.loads(source_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise SafeError("Reviewed DNS source or scope is invalid JSON.")
    with tempfile.TemporaryDirectory(prefix="dns-source-validate-") as temp:
        work = Path(temp)
        os.chmod(work, 0o700)
        summary = prepare(str(source_path), str(ownership_path), "normal", str(work / "dns_records.tf.json"))
        check_reviewed_scope(scope, source)
        shutil.copy2(root / "versions.tf", work / "versions.tf")
        shutil.copy2(root / ".terraform.lock.hcl", work / ".terraform.lock.hcl")
        run_private([tofu, "init", "-backend=false", "-input=false", "-lockfile=readonly", "-no-color"],
                    work, "init.log", runner)
        run_private([tofu, "validate", "-no-color"], work, "validate.log", runner)
    print("Reviewed DNS source validated: {} managed resource(s).".format(len(summary["resource_addresses"])))


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        # The repository root holds no plaintext source: name the directory that does, such as `example`.
        raise SystemExit("usage: python3 -m scripts.validate_source DATA_ROOT")
    try:
        validate_source(data_root=args[0])
    except SafeError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
