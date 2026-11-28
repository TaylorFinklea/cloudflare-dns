"""Decrypt a downloaded plan or inventory artifact for owner review, using the age identity in Bitwarden Secrets Manager.

Requires `bws` (with BWS_ACCESS_TOKEN in the environment) and `age` on PATH. The identity is read from
`bws` stdout and handed to `age` on stdin; it is never written to disk or printed.
"""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from scripts.age_crypto import CryptoError, decrypt_file
from scripts.cloudflare_dns import _atomic_private_write
from scripts.plan_artifact import MAX_MANIFEST_BYTES, MAX_PLAN_BYTES


MAX_INVENTORY_BYTES = 16 * 1024 * 1024
LIMITS = {"dns.tfplan.age": MAX_PLAN_BYTES, "manifest.json.age": MAX_MANIFEST_BYTES,
          "inventory.json.age": MAX_INVENTORY_BYTES}


def fetch_identity(secret_id, runner=subprocess.run):
    try:
        result = runner(["bws", "secret", "get", secret_id, "--output", "json"], stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL, check=False, timeout=60)
        value = json.loads(result.stdout)["value"] if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        value = None
    if not isinstance(value, str) or not value:
        raise CryptoError("Could not read the age identity from Bitwarden Secrets Manager.")
    return value


def review(artifact_dir, secret_id, output_dir, expected_plan_sha=None, runner=subprocess.run):
    files = sorted(path for path in Path(artifact_dir).iterdir() if path.name in LIMITS)
    if not files:
        raise CryptoError("No encrypted DNS artifact files were found.")
    identity = fetch_identity(secret_id, runner)
    outputs = {}
    for path in files:
        plain = decrypt_file(path, identity, LIMITS[path.name])
        target = Path(output_dir) / path.name[:-len(".age")]
        _atomic_private_write(target, plain)
        outputs[target.name] = plain
        print("Decrypted {} -> {}".format(path.name, target))
    if "dns.tfplan" in outputs:
        digest = hashlib.sha256(outputs["dns.tfplan"]).hexdigest()
        manifest = json.loads(outputs.get("manifest.json", b"{}"))
        if manifest.get("plan_sha256") != digest:
            raise CryptoError("Decrypted plan does not match its manifest digest; do not approve it.")
        # The manifest travels in the same artifact, so only the digest from the plan run log is independent.
        if expected_plan_sha is None:
            raise CryptoError("Pass --expect-plan-sha with the digest printed by the plan run.")
        if expected_plan_sha != digest:
            raise CryptoError("Decrypted plan does not match the digest printed by the plan run; do not approve it.")
        print("Plan SHA-256 {} matches the manifest and the plan run.".format(digest))
    return outputs


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_dir", help="Directory holding the unzipped Actions artifact.")
    parser.add_argument("--bws-secret-id", required=True, help="Bitwarden Secrets Manager secret ID of the age identity.")
    parser.add_argument("--expect-plan-sha", help="Plan SHA-256 printed in the plan run log (required for plan artifacts).")
    parser.add_argument("--output-dir", default=".private/review")
    args = parser.parse_args(argv)
    try:
        review(args.artifact_dir, args.bws_secret_id, args.output_dir, args.expect_plan_sha)
    except (CryptoError, OSError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
