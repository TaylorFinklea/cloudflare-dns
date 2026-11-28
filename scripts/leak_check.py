"""Refuse to seal or plan while a real DNS identifier is readable in a tracked file.

The real source lives in the repository only as the sealed bundle. This check derives tokens from the
decrypted source and looks for them in every other tracked file. It reports file and line only, never the
token, so its output is safe in a public log. It is defence in depth: by the time a plan runs, a leaked
commit is already public, so `sealed_source seal` runs the same check before the owner commits.
"""

import ipaddress
import json
import re
import subprocess
from pathlib import Path

from scripts.cloudflare_dns import SafeError


HEX_ID = re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")
MIN_VALUE_LENGTH = 8
DOCUMENTATION_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "100::/64"))


def _normal(value):
    return value.strip().strip('"').rstrip(".").lower()


def _is_documentation_address(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in DOCUMENTATION_NETWORKS)


def _address_forms(value):
    """Every spelling of an IP address worth matching, or an empty set for anything else."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return set()
    return {value, address.compressed, address.exploded}


def tokens(documents):
    """Lower-cased strings that identify the real deployment: IDs, zone names, record values.

    Record names need no tokens of their own: every valid one contains its zone name, and a short relative
    name would match almost any file.
    """
    found = set(HEX_ID.findall(json.dumps(documents, sort_keys=True).lower()))
    zones = documents.get("account_scope", {}).get("zones", [])
    found.update(_normal(zone["name"]) for zone in zones if isinstance(zone, dict) and isinstance(zone.get("name"), str))
    values = []
    resources = documents.get("records", {}).get("resource", {}).get("cloudflare_dns_record", {})
    for attrs in resources.values():
        if isinstance(attrs, dict):
            # Comments and tags are free text ("production"), so they are not tokens: they would match
            # ordinary prose and block every plan. A hostname inside one still contains its zone name.
            values.append(attrs.get("content"))
            if isinstance(attrs.get("data"), dict):
                values.extend(attrs["data"].values())
    for entry in documents.get("ownership", {}).get("records", {}).values():
        metadata = entry.get("expected_metadata") if isinstance(entry, dict) else None
        if isinstance(metadata, dict):
            values.extend(metadata.values())
    for value in values:
        if isinstance(value, str):
            value = _normal(value)
            # Addresses count at any length; other short values (a priority, "mail") would match everywhere.
            if _is_documentation_address(value):
                continue
            found.update(_address_forms(value) or ({value} if len(value) >= MIN_VALUE_LENGTH else set()))
    return {token for token in found if token}


def _git(root, *args):
    try:
        result = subprocess.run(["git", *args], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        raise SafeError("Tracked files could not be read for the leak check.")
    if result.returncode != 0:
        raise SafeError("Tracked files could not be read for the leak check.")
    return result.stdout


def tracked_files(root):
    """Every path in the index, so staged files are checked before they are committed."""
    return [name for name in _git(root, "ls-files", "-z").decode("utf-8", "surrogateescape").split("\0") if name]


def _versions(root, name, staged):
    """The file as it is on disk and, when `staged`, as the index would commit it."""
    try:
        yield (Path(root) / name).read_bytes()
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
        pass  # deleted on disk, or a submodule; the staged version below still counts
    except OSError:
        raise SafeError("A tracked file could not be read for the leak check.")
    if staged:
        yield _git(root, "show", ":" + name)


def scan(found, root, exempt, files=None):
    """Return sorted (place, line) pairs where a token appears; `exempt` is the sealed bundle's exact path.

    By default every path in the Git index is read twice, as staged and as it is on disk, so neither a
    staged leak hidden by a later edit nor an unstaged one is missed. `files` limits the scan to those
    working-tree paths. A path whose own name contains a token is reported by position, never by name.
    """
    staged = files is None
    hits = set()
    for position, name in enumerate(tracked_files(root) if staged else files, 1):
        if name == Path(exempt).as_posix():
            continue
        place = name
        if any(token in name.lower() for token in found):
            place = "tracked path #{}".format(position)
            hits.add((place, 0))
        for content in _versions(root, name, staged):
            text = content.decode("utf-8", "ignore").lower()
            if not any(token in text for token in found):
                continue
            lines = [number for number, line in enumerate(text.splitlines(), 1) if any(token in line for token in found)]
            # A token that spans lines matches the file but no single line; report the file all the same.
            hits.update((place, number) for number in (lines or [0]))
    return sorted(hits)


def require_clean(documents, root, exempt, files=None):
    hits = scan(tokens(documents), root, exempt, files)
    if hits:
        places = ", ".join("{}:{}".format(place, line) for place, line in hits[:20])
        raise SafeError("Tracked files contain real DNS identifiers at {}{}.".format(
            places, " and more" if len(hits) > 20 else ""))
