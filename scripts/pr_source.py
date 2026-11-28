"""Read a pull request's sealed DNS source as data, from Git objects, without checking the pull request out.

`dns-preview.yml` runs on `pull_request_target`: its code is `main`'s and its later steps hold credentials.
Nothing a pull request supplies may therefore be executed, imported or followed as a path. This module looks
at exactly two things from the pull request: the list of paths it changes, and the blob stored at
`live/dns-source.json.age`. Both are read with `git` plumbing from fetched objects.

A pull request that does not touch the sealed source needs no preview. One that does must come from the
owner, from a branch of this repository, target `main`, and change that one file and nothing else, so the
preview (main's code on the pull request's bundle) is exactly what a deploy will run after the merge.
"""

import base64
import os
import re
import subprocess
import sys
from pathlib import Path

from scripts import sealed_source, settings
from scripts.cloudflare_dns import SafeError, _atomic_private_write
from scripts.plan_artifact import ArtifactError, ciphertext_limit, verify_trigger
from scripts.workflow_guard import check_environment


BUNDLE_PATH = sealed_source.BUNDLE.as_posix()
SHA = re.compile(r"^[0-9a-f]{40}$")
NUMBER = re.compile(r"^[1-9][0-9]{0,9}$")
REFUSED = SafeError("A pull request may change the sealed DNS source only if the owner opened it from a branch "
                    "of this repository, against main, and it changes that one file and nothing else.")


def _git(root, args, token=None, limit=None):
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    if token:
        # Passed through the environment, never argv, and only to this one command.
        credential = base64.b64encode(("x-access-token:" + token).encode()).decode()
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
                    "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic " + credential})
    try:
        result = subprocess.run(["git", *args], cwd=root, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        raise SafeError("Git could not read the pull request.")
    if result.returncode != 0 or (limit is not None and len(result.stdout) > limit):
        raise SafeError("Git could not read the pull request.")
    return result.stdout


def pull_request(context):
    """The triggering pull request's identity, as GitHub put it in the event payload."""
    number, head, base = (context.get(key, "") for key in ("PR_NUMBER", "PR_HEAD_SHA", "PR_BASE_SHA"))
    if not NUMBER.fullmatch(number) or not SHA.fullmatch(head) or not SHA.fullmatch(base):
        raise SafeError("Pull request identity is missing or malformed.")
    return {"number": number, "head": head, "base": base}


def fetch_head(pull, root=".", token=None):
    """Fetch the pull request's commits as objects only; the working tree stays on main."""
    _git(root, ["fetch", "--no-tags", "--quiet", "origin", "refs/pull/{}/head".format(pull["number"])], token)
    if _git(root, ["rev-parse", "--verify", "FETCH_HEAD^{commit}"]).decode().strip() != pull["head"]:
        raise SafeError("The fetched pull request head is not the commit this run was triggered for.")


def changed_paths(pull, root="."):
    """Every path the pull request changes relative to where it branched from main."""
    merge_base = _git(root, ["merge-base", pull["base"], pull["head"]]).decode().strip()
    if not SHA.fullmatch(merge_base):
        raise SafeError("The pull request does not share history with main.")
    listing = _git(root, ["diff", "--name-only", "--no-renames", "-z", merge_base, pull["head"]])
    return sorted(name for name in listing.decode("utf-8", "surrogateescape").split("\0") if name)


def bundle_blob(pull, root="."):
    """The sealed source exactly as committed on the pull request: a regular file, size-capped."""
    entry = _git(root, ["ls-tree", "-z", pull["head"], "--", BUNDLE_PATH]).decode("utf-8", "surrogateescape")
    match = re.fullmatch(r"100644 blob ([0-9a-f]{40})\t" + re.escape(BUNDLE_PATH) + "\0", entry)
    if not match:
        raise SafeError("The pull request's sealed DNS source is not a regular file.")
    limit = ciphertext_limit(sealed_source.MAX_SOURCE_BYTES)
    size = _git(root, ["cat-file", "-s", match.group(1)]).decode().strip()
    if not size.isdigit() or int(size) > limit:
        raise SafeError("The pull request's sealed DNS source exceeds its size limit.")
    return _git(root, ["cat-file", "blob", match.group(1)], limit=limit)


def gate(context, root=".", environment_checker=None):
    """Return the pull request if it needs a preview, None if it does not touch the DNS source.

    Raises when it touches the source but is not an owner pull request that changes only that file.
    """
    pull = pull_request(context)
    fetch_head(pull, root, context.get("GITHUB_TOKEN"))
    paths = changed_paths(pull, root)
    if BUNDLE_PATH not in paths:
        return None
    try:
        verify_trigger(context, "pull_request_target")
        owner, repository_id = settings.owner_login(context), settings.repository_id(context)
        repository = settings.repository(context)
    except (ArtifactError, settings.SettingsError):
        raise REFUSED
    if (paths != [BUNDLE_PATH] or context.get("PR_AUTHOR") != owner or context.get("PR_BASE_REF") != "main"
            or context.get("PR_HEAD_REPOSITORY_ID") != str(repository_id)):
        raise REFUSED
    if context.get("DNS_DEPLOY_ENABLED") != "true":
        raise SafeError("Automatic DNS deploys are disabled, so no preview can approve a change.")
    try:
        (environment_checker or check_environment)(repository, "dns-preview", context.get("GITHUB_TOKEN", ""))
    except ArtifactError as exc:
        raise SafeError(str(exc))
    return pull


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if args == ["gate"]:
            needed = gate(os.environ) is not None
            if os.environ.get("GITHUB_OUTPUT"):
                with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                    out.write("preview={}\n".format("true" if needed else "false"))
            print("This pull request changes the sealed DNS source; a preview is required." if needed
                  else "This pull request does not change the sealed DNS source; no preview is needed.")
        elif len(args) == 2 and args[0] == "extract":
            pull = gate(os.environ)
            if pull is None:
                raise SafeError("This pull request does not change the sealed DNS source.")
            _atomic_private_write(Path(args[1]), bundle_blob(pull))
            print("Extracted the pull request's sealed DNS source as data.")
        else:
            raise SystemExit("usage: python3 -m scripts.pr_source gate | extract TARGET")
    except SafeError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
