#!/usr/bin/env python3
"""Fail closed unless OpenTofu metadata names the approved Cloudflare R2 state key."""

import argparse
import json
import os
import sys


class BackendError(Exception):
    pass


def check_backend(metadata_path, environment=None):
    env = os.environ if environment is None else environment
    required = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "R2_ACCOUNT_ID", "R2_STATE_BUCKET", "R2_STATE_KEY")
    if any(not env.get(name) for name in required):
        raise BackendError("Required R2 state identity or credentials are missing.")
    try:
        with open(metadata_path, "r", encoding="utf-8") as source:
            metadata = json.load(source)
    except (OSError, json.JSONDecodeError):
        raise BackendError("OpenTofu backend metadata is missing or invalid.")
    backend = metadata.get("backend") if isinstance(metadata, dict) else None
    config = backend.get("config") if isinstance(backend, dict) else None
    if not isinstance(backend, dict) or backend.get("type") != "s3" or not isinstance(config, dict):
        raise BackendError("OpenTofu is not initialized with the expected S3-compatible backend.")
    endpoint = config.get("endpoints", {}).get("s3") if isinstance(config.get("endpoints"), dict) else config.get("endpoint")
    expected_endpoint = "https://{}.r2.cloudflarestorage.com".format(env["R2_ACCOUNT_ID"])
    if (
        endpoint != expected_endpoint
        or config.get("bucket") != env["R2_STATE_BUCKET"]
        or config.get("key") != env["R2_STATE_KEY"]
        or config.get("region") != "auto"
        or config.get("use_lockfile") is not True
        or config.get("skip_credentials_validation") is not True
        or config.get("skip_region_validation") is not True
        or config.get("skip_requesting_account_id") is not True
        or config.get("skip_metadata_api_check") is not True
        or config.get("force_path_style") is not True
    ):
        raise BackendError("Initialized S3 backend does not match the approved R2 endpoint, key, and lock settings.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", default=".terraform/terraform.tfstate")
    args = parser.parse_args(argv)
    try:
        check_backend(args.metadata)
    except BackendError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    print("Expected Cloudflare R2 backend identity and credentials are present.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
