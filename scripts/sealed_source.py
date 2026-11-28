"""The real DNS source lives in the repository only as one age-encrypted bundle.

`live/dns-source.json.age` holds the records, the ownership manifest and the account scope together, so a
commit can never carry a mismatched set. Privileged workflows decrypt it on the runner. The owner works on a
private plaintext copy:

    python3 -m scripts.sealed_source open --bws-secret-id ID    # decrypt to .private/source/
    python3 -m scripts.sealed_source diff --bws-secret-id ID    # what changed against origin/main
    python3 -m scripts.sealed_source seal --bws-secret-id ID    # validate, leak-check, encrypt, verify

`open`, `diff` and the verification in `seal` fetch the age identity from Bitwarden Secrets Manager with
`bws` (BWS_ACCESS_TOKEN in the environment); it is handed to `age` on stdin and never written to disk.
"""

import argparse
import difflib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from scripts import leak_check
from scripts.age_crypto import CryptoError, decrypt_file, encrypt_bytes
from scripts.cloudflare_dns import SafeError, _atomic_private_write
from scripts.review_artifact import fetch_identity
from scripts.settings import AGE_RECIPIENT, SettingsError, age_recipient
from scripts.validate_source import validate_source


BUNDLE = Path("live") / "dns-source.json.age"
MAX_SOURCE_BYTES = 4 * 1024 * 1024
MEMBERS = {"records": Path("zones") / "records.tf.json", "ownership": Path("ownership.json"),
           "account_scope": Path("account-scope.json")}


def parse(plaintext):
    """Return the three source documents from decrypted bundle bytes, or fail without echoing them."""
    error = SafeError("Sealed DNS source is not a valid bundle.")
    if not isinstance(plaintext, bytes) or len(plaintext) > MAX_SOURCE_BYTES:
        raise error
    try:
        bundle = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise error
    if (not isinstance(bundle, dict) or set(bundle) != {"format_version"} | set(MEMBERS)
            or bundle["format_version"] != 1 or not all(isinstance(bundle[name], dict) for name in MEMBERS)):
        raise error
    return {name: bundle[name] for name in MEMBERS}


def pack(source_dir):
    """Read the plaintext source files and return (canonical bundle bytes, documents)."""
    documents = {}
    for name, relative in MEMBERS.items():
        try:
            documents[name] = json.loads((Path(source_dir) / relative).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            raise SafeError("Plaintext DNS source is missing or is not valid JSON.")
    plaintext = (json.dumps({"format_version": 1, **documents}, sort_keys=True, separators=(",", ":")) + "\n").encode()
    return plaintext, parse(plaintext)


def unpack(documents, target_dir, replace=False):
    """Write the source files into a fresh private directory, swapping it in only when complete.

    An existing `target_dir` may hold edits that were never sealed, so it is kept unless `replace` is set.
    """
    target = Path(target_dir)
    # Only the source directory itself is made private: its parent may be a directory the caller shares.
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise SafeError("Private source path must not be a symlink.")
    if target.exists() and not replace:
        raise SafeError("Private source directory already exists; seal or remove it, or pass --force to discard it.")
    staging = Path(tempfile.mkdtemp(prefix=".unseal-", dir=str(target.parent)))
    previous = None
    try:
        for name, relative in MEMBERS.items():
            _atomic_private_write(staging / relative, json.dumps(documents[name], indent=2, sort_keys=True) + "\n")
        if target.exists():
            previous = Path(tempfile.mkdtemp(prefix=".replaced-", dir=str(target.parent))) / "source"
            os.replace(target, previous)
        try:
            os.replace(staging, target)
        except Exception:
            # Put the old source back. If even that fails, it stays in its `.replaced-*` directory.
            if previous is not None:
                os.replace(previous, target)
            raise
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        if previous is not None and not previous.exists():
            shutil.rmtree(previous.parent, ignore_errors=True)
        raise
    if previous is not None:
        shutil.rmtree(previous.parent, ignore_errors=True)


def unseal(identity, target_dir, bundle=BUNDLE, replace=False):
    """Decrypt the bundle into `target_dir` and return its documents."""
    try:
        documents = parse(decrypt_file(bundle, identity, MAX_SOURCE_BYTES))
    except CryptoError:
        raise SafeError("Sealed DNS source could not be decrypted with the configured age identity.")
    unpack(documents, target_dir, replace)
    return documents


def seal(source_dir, recipient, repo_root=".", bundle=None, identity=None, validator=validate_source, files=None):
    """Validate and leak-check the plaintext source, then encrypt it over the bundle.

    With `identity`, the new ciphertext is decrypted and compared before it replaces the old bundle, so a
    wrong recipient cannot leave `main` with a source nobody can open.
    """
    root = Path(repo_root)
    bundle = root / BUNDLE if bundle is None else Path(bundle)
    plaintext, documents = pack(source_dir)
    validator(root=root, data_root=source_dir)
    leak_check.require_clean(documents, root, BUNDLE, files)
    bundle.parent.mkdir(parents=True, exist_ok=True)
    # The plaintext goes to age on stdin, so no plaintext copy is written anywhere. The ciphertext lands under
    # a fresh, unpredictable name beside the bundle and replaces it only once it is known to be good.
    descriptor, staged = tempfile.mkstemp(prefix=".bundle-", dir=str(bundle.parent))
    replaced = False
    try:
        os.close(descriptor)
        try:
            encrypt_bytes(plaintext, staged, recipient)
            if identity is not None and decrypt_file(staged, identity, MAX_SOURCE_BYTES) != plaintext:
                raise CryptoError("mismatch")
        except CryptoError:
            raise SafeError("Sealing failed, or the new bundle does not open with the deployment identity.")
        os.chmod(staged, 0o644)
        with open(staged, "rb") as written:
            os.fsync(written.fileno())
        os.replace(staged, bundle)
        replaced = True
    finally:
        # Also runs on an interrupt, so no half-written file is left beside the bundle.
        if not replaced and os.path.exists(staged):
            os.unlink(staged)
    return documents


def base_documents(identity, ref, repo_root="."):
    """Decrypt the bundle as committed at `ref`, without touching the working tree."""
    with tempfile.TemporaryDirectory(prefix="dns-base-") as temp:
        path = Path(temp) / "base.age"
        try:
            with open(path, "wb") as out:
                result = subprocess.run(["git", "show", "{}:{}".format(ref, BUNDLE.as_posix())], cwd=repo_root,
                                        stdout=out, stderr=subprocess.DEVNULL, check=False, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            raise SafeError("The base bundle could not be read from Git.")
        if result.returncode != 0:
            raise SafeError("The base bundle could not be read from Git.")
        try:
            return parse(decrypt_file(path, identity, MAX_SOURCE_BYTES))
        except CryptoError:
            raise SafeError("The base bundle could not be decrypted with the configured age identity.")


def diff(base, current):
    """Unified diff of the plaintext documents, for the owner's terminal only."""
    lines = []
    for name, relative in MEMBERS.items():
        before = json.dumps(base[name], indent=2, sort_keys=True).splitlines()
        after = json.dumps(current[name], indent=2, sort_keys=True).splitlines()
        lines.extend(difflib.unified_diff(before, after, "base/" + relative.as_posix(),
                                          "edited/" + relative.as_posix(), lineterm=""))
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("open", "diff", "seal"))
    parser.add_argument("--dir", default=".private/source", help="Private plaintext source directory.")
    parser.add_argument("--bws-secret-id", help="Bitwarden Secrets Manager secret ID of the age identity.")
    parser.add_argument("--base", default="origin/main", help="Git ref to diff against.")
    parser.add_argument("--recipient", help="age recipient; defaults to DNS_AGE_RECIPIENT.")
    parser.add_argument("--force", action="store_true",
                        help="open even if the private source directory exists, discarding what is in it.")
    parser.add_argument("--skip-verify", action="store_true",
                        help="seal without checking that the new bundle opens (no Bitwarden access needed).")
    args = parser.parse_args(argv)
    try:
        needs_identity = args.command != "seal" or not args.skip_verify
        if needs_identity and not args.bws_secret_id:
            raise SafeError("Pass --bws-secret-id (or --skip-verify with seal).")
        identity = fetch_identity(args.bws_secret_id) if needs_identity else None
        if args.command == "open":
            unseal(identity, args.dir, replace=args.force)
            print("Decrypted the DNS source to {} (ignored by Git).".format(args.dir))
        elif args.command == "diff":
            changes = diff(base_documents(identity, args.base), pack(args.dir)[1])
            print("\n".join(changes) if changes else "No changes against {}.".format(args.base))
        else:
            recipient = args.recipient or age_recipient()
            if not AGE_RECIPIENT.fullmatch(recipient):
                raise SafeError("The age recipient is malformed.")
            if identity is None:
                print("warning: not verified; a bundle sealed to the wrong recipient cannot be opened by "
                      "the pipeline.", file=sys.stderr)
            seal(args.dir, recipient, identity=identity)
            print("Sealed {} into {}. Commit that file.".format(args.dir, BUNDLE))
    except (SafeError, CryptoError, SettingsError, OSError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
