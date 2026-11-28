"""age encryption for Actions artifacts, which are readable by anyone who can read the repository.

The recipient is a public repository variable. The identity is passed to `age` on stdin, never through argv
or a file, and callers remove it from os.environ so child processes do not inherit it. Like every runner
secret, it remains readable to same-user processes through the Python process's initial environment.
"""

import os
import re
import subprocess
import sys

from scripts.settings import age_recipient


class CryptoError(Exception):
    pass


AGE = "age"
IDENTITY_LINE = re.compile(r"^AGE-SECRET-KEY-1[0-9A-Z]{58}$")


def _minimal_env():
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}


def encrypt_file(source, target, recipient=None, runner=subprocess.run):
    recipient = age_recipient() if recipient is None else recipient
    try:
        result = runner([AGE, "--encrypt", "--recipient", recipient, "--output", str(target), "--", str(source)],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        env=_minimal_env(), check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        raise CryptoError("age encryption could not run.")
    if result.returncode != 0:
        raise CryptoError("age encryption failed; details were suppressed.")


def encrypt_bytes(data, target, recipient=None, runner=subprocess.run):
    """Encrypt in-memory plaintext to `target`; the plaintext reaches age on stdin and never touches disk."""
    recipient = age_recipient() if recipient is None else recipient
    try:
        result = runner([AGE, "--encrypt", "--recipient", recipient, "--output", str(target)], input=data,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=_minimal_env(),
                        check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        raise CryptoError("age encryption could not run.")
    if result.returncode != 0:
        raise CryptoError("age encryption failed; details were suppressed.")


def require_identity(identity):
    lines = [line.strip() for line in identity.splitlines()] if isinstance(identity, str) else []
    keys = [line for line in lines if line and not line.startswith("#")]
    if len(keys) != 1 or not IDENTITY_LINE.fullmatch(keys[0]):
        raise CryptoError("age identity is missing or malformed.")
    return keys[0] + "\n"


def decrypt_file(source, identity, max_bytes, runner=subprocess.run):
    """Return plaintext bytes; the identity reaches age only through stdin."""
    key = require_identity(identity)
    try:
        # age adds a small header and 16 bytes per 64 KiB chunk, so a larger file cannot fit the limit.
        oversized = os.path.getsize(source) > max_bytes + max_bytes // 1024 + 65536
    except OSError:
        raise CryptoError("age decryption could not run.")
    if oversized:
        raise CryptoError("Encrypted payload exceeds its size limit.")
    try:
        result = runner([AGE, "--decrypt", "--identity", "-", "--", str(source)], input=key.encode("ascii"),
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_minimal_env(),
                        check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        raise CryptoError("age decryption could not run.")
    if result.returncode != 0 or not isinstance(result.stdout, bytes):
        raise CryptoError("age decryption failed; the artifact or identity is wrong.")
    if len(result.stdout) > max_bytes:
        raise CryptoError("Decrypted payload exceeds its size limit.")
    return result.stdout


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3 or args[0] != "encrypt":
        raise SystemExit("usage: python3 -m scripts.age_crypto encrypt SOURCE TARGET")
    try:
        encrypt_file(args[1], args[2])
    except (CryptoError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    print("Encrypted artifact payload for the configured age recipient.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
