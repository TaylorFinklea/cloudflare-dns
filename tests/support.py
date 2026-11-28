"""Example deployment identity shared by tests; no real owner, repository, or bucket."""

import os
import subprocess

OWNER = "example-owner"
REPOSITORY_ID = 123456789
REPOSITORY = "example-owner/cloudflare-dns"
BUCKET = "example-dns-state"
STATE_KEY = "dns/production.tfstate"
AGE_RECIPIENT = "age1" + "q" * 58

# Synthetic approved-retirement pins. Production code ships with none; tests patch these in.
RETIREMENT_ZONE = "d" * 32
RETIREMENT_PINS = {
    RETIREMENT_ZONE + "/" + "1" * 32: (
        {"flatten_cname": False}, {"flatten_cname": False, "ipv4_only": False, "ipv6_only": False}),
    RETIREMENT_ZONE + "/" + "2" * 32: ({}, {"flatten_cname": None, "ipv4_only": None, "ipv6_only": None}),
    RETIREMENT_ZONE + "/" + "3" * 32: ({}, {"flatten_cname": None, "ipv4_only": None, "ipv6_only": None}),
}


def retirement_manifest():
    """Ownership entries and the matching `retirements` block for the synthetic pinned records."""
    shapes = {"1" * 32: ("retired.example.test", "CNAME", "retired-site.pages.example", True),
              "2" * 32: ("api.retired.example.test", "A", "192.0.2.44", False),
              "3" * 32: ("_verify.api.retired.example.test", "TXT", '"example-verification"', False)}
    entries, records = {}, {}
    for remote_id, (api_settings, provider_settings) in RETIREMENT_PINS.items():
        record_id = remote_id.partition("/")[2]
        name, record_type, content, proxied = shapes[record_id]
        address = "cloudflare_dns_record.dns_" + record_id
        before = {"id": record_id, "zone_id": RETIREMENT_ZONE, "name": name, "type": record_type,
                  "content": content, "ttl": 1, "proxied": proxied, "settings": api_settings, "tags": []}
        entries[remote_id] = {"disposition": "approved_retirement", "expected_type": record_type, "address": address}
        records[remote_id] = {"address": address, "before": before,
                              "provider_before": dict(before, settings=provider_settings)}
    return entries, {"format_version": 1, "records": records}


IDENTITY = {"DNS_OWNER_LOGIN": OWNER, "DNS_REPOSITORY_ID": str(REPOSITORY_ID), "GITHUB_REPOSITORY": REPOSITORY,
            "R2_STATE_BUCKET": BUCKET, "R2_STATE_KEY": STATE_KEY, "DNS_AGE_RECIPIENT": AGE_RECIPIENT}


def git_stage_all(root):
    """Make `root` a Git repository with every file staged, as a runner checkout or a pre-commit tree is."""
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    if not (root / ".git").exists():
        subprocess.run(["git", "init", "-q"], cwd=root, check=True, env=env)
    subprocess.run(["git", "add", "-A", "--", "."], cwd=root, check=True, env=env)
