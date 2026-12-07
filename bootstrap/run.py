"""Run the credentials-as-code root with every secret taken from Bitwarden or typed at a prompt.

    python3 -m bootstrap.run plan         --settings-secret-id ID --identity-secret-id ID
    python3 -m bootstrap.run apply        --settings-secret-id ID --identity-secret-id ID
    python3 -m bootstrap.run rotate       --settings-secret-id ID --identity-secret-id ID
    python3 -m bootstrap.run recover      --settings-secret-id ID --identity-secret-id ID
    python3 -m bootstrap.run age-identity --settings-secret-id ID --identity-secret-id ID

`plan` and `apply` mint the five Cloudflare tokens the DNS pipeline uses and write them into the GitHub
environment secrets. `rotate` replaces every token. `recover` pushes a state that a failed run left on disk.
`age-identity` copies the age identity from Bitwarden into the three environments.

Needs `bws` (BWS_ACCESS_TOKEN in the environment), `gh` (signed in to github.com), `git`, `age` and `tofu`
on PATH. The one thing typed by hand is a short-lived Cloudflare token that may create account tokens.
Secrets reach OpenTofu only through the child process environment: never an argument, never the calling
shell, and never a file in the clear.
"""

import argparse
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import warnings
from datetime import datetime, timezone
from pathlib import Path

from scripts import sealed_source, settings as deployment
from scripts.age_crypto import CryptoError, decrypt_file
from scripts.cloudflare_dns import SafeError
from scripts.github_api import NoRedirect
from scripts.plan_artifact import ArtifactError
from scripts.review_artifact import fetch_identity
from scripts.workflow_guard import check_environment


ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
ENVIRONMENTS = ("dns-plan", "dns-apply", "dns-preview")
STATE_OBJECT = "cloudflare-dns/credentials.tfstate"
ERRORED = "errored.tfstate"
MAIN = "refs/remotes/origin/main"
CLOUDFLARE = "https://api.cloudflare.com/client/v4"
GITHUB = "https://api.github.com"
# The only things allowed in this directory. A stray `*.tfvars` or `*_override.tf` would outrank the values
# this wrapper verifies, so anything unexpected stops the run.
EXPECTED_FILES = {"versions.tf", "main.tf", "run.py", "__init__.py", ".terraform.lock.hcl", "tests", ".terraform",
                  "__pycache__", ERRORED}
# All the wrapper passes on from the calling shell. `HOME` is deliberately absent: OpenTofu gets an empty
# one, so no `.tofurc`, provider override or AWS profile on the workstation can change what it runs.
PASSED_THROUGH = ("PATH", "TERM", "LANG", "TMPDIR")

HEX32 = re.compile(r"^[0-9a-f]{32}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
# No quote, backslash or interpolation character: the passphrase is placed inside an HCL string.
PASSPHRASE = re.compile(r"^[A-Za-z0-9+/=_-]{32,200}$")
ROTATION = re.compile(r"^[0-9A-Za-z]{1,20}$")
FIELDS = {"repository", "repository_id", "dns_state_bucket", "dns_state_key", "bootstrap_bucket",
          "bootstrap_access_key_id", "bootstrap_secret_access_key", "state_passphrase"}


class BootstrapError(Exception):
    pass


def read_settings(secret_id, runner=subprocess.run):
    """The run's settings and its two long-lived secrets, from one Bitwarden secret holding JSON."""
    malformed = BootstrapError(
        "The bootstrap settings in Bitwarden are incomplete or malformed. The credential state needs its own "
        "bucket, and the passphrase must be 32 or more characters from A-Z a-z 0-9 + / = _ -.")
    try:
        data = json.loads(fetch_identity(secret_id, runner))
    except (CryptoError, ValueError):
        raise BootstrapError("Could not read the bootstrap settings from Bitwarden Secrets Manager.")
    if not isinstance(data, dict) or set(data) != FIELDS:
        raise malformed
    text = lambda key, pattern: isinstance(data[key], str) and pattern.fullmatch(data[key])
    try:
        # The same rules the DNS pipeline applies when it starts, so a value it would reject is never published.
        deployment.state_bucket({"R2_STATE_BUCKET": data["dns_state_bucket"]})
        deployment.state_key({"R2_STATE_KEY": data["dns_state_key"]})
        deployment.state_bucket({"R2_STATE_BUCKET": data["bootstrap_bucket"]})
    except deployment.SettingsError:
        raise malformed
    if (not text("repository", deployment.REPOSITORY) or isinstance(data["repository_id"], bool)
            or not isinstance(data["repository_id"], int) or data["repository_id"] < 1
            or data["bootstrap_bucket"] == data["dns_state_bucket"]
            or not text("bootstrap_access_key_id", HEX32) or not text("bootstrap_secret_access_key", HEX64)
            or not text("state_passphrase", PASSPHRASE)):
        raise malformed
    return data


def tool_environment(parent=None):
    """Environment for `gh` and `git`: the user's own login for github.com, with no token or host override."""
    parent = os.environ if parent is None else parent
    environment = {name: parent[name] for name in (*PASSED_THROUGH, "HOME") if parent.get(name)}
    environment["GH_HOST"] = "github.com"
    return environment


def git(arguments, root, runner, capture=False):
    """Run Git on this checkout with the allowlisted environment, so no GIT_DIR or similar can redirect it."""
    try:
        result = runner(["git", *arguments], cwd=root, env=tool_environment(), stderr=subprocess.DEVNULL,
                        stdout=subprocess.PIPE if capture else subprocess.DEVNULL, check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result


def source_facts(config, identity, root=ROOT, runner=subprocess.run):
    """Account ID and adopted zone IDs from the sealed DNS source as merged on the pinned repository's main.

    Neither the working tree nor a differently named remote is trusted for this: a local or unmerged bundle
    could name other zones. This directory must also be exactly what is on main, so the configuration and
    tests OpenTofu loads are the reviewed ones.
    """
    origin = git(["remote", "get-url", "origin"], root, runner, capture=True)
    url = origin.stdout.decode("utf-8", "replace").strip() if origin is not None and origin.returncode == 0 else ""
    address = url[:-4] if url.endswith(".git") else url
    if address not in ("https://github.com/" + config["repository"], "git@github.com:" + config["repository"],
                       "ssh://git@github.com/" + config["repository"]):
        raise BootstrapError("This checkout's origin is not the repository pinned in the bootstrap settings.")
    fetched = git(["fetch", "--quiet", "origin", "+refs/heads/main:" + MAIN], root, runner)
    if fetched is None or fetched.returncode != 0:
        raise BootstrapError("Could not fetch main from origin to read the reviewed DNS source.")
    status = git(["status", "--porcelain", "--untracked-files=all", "--", "bootstrap"], root, runner, capture=True)
    same = git(["diff", "--quiet", MAIN, "--", "bootstrap"], root, runner)
    if status is None or status.returncode != 0 or status.stdout.strip() or same is None or same.returncode != 0:
        raise BootstrapError("bootstrap/ differs from origin/main. Run this from a clean checkout of main.")
    shown = git(["show", "{}:{}".format(MAIN, sealed_source.BUNDLE.as_posix())], root, runner, capture=True)
    if shown is None or shown.returncode != 0 or not shown.stdout:
        raise BootstrapError("The sealed DNS source could not be read from origin/main.")
    try:
        with tempfile.TemporaryDirectory(prefix="dns-reviewed-") as temp:
            bundle = Path(temp) / "bundle.age"
            bundle.write_bytes(shown.stdout)  # ciphertext
            scope = sealed_source.parse(decrypt_file(bundle, identity, sealed_source.MAX_SOURCE_BYTES))["account_scope"]
        account, zones = scope["account_id"], sorted(
            zone["id"] for zone in scope["zones"] if zone["disposition"] == "adopt")
    except (CryptoError, SafeError, KeyError, TypeError):
        raise BootstrapError("The sealed DNS source on origin/main could not be opened with the age identity "
                             "from Bitwarden.")
    if not isinstance(account, str) or not HEX32.fullmatch(account) or not zones or not all(
            isinstance(zone, str) and HEX32.fullmatch(zone) for zone in zones):
        raise BootstrapError("The sealed DNS source does not name an account and its adopted zones.")
    return account, zones


def no_redirect_open(request, timeout=30):
    """Open a request without following redirects, so a bearer token is only ever sent to the host named."""
    return urllib.request.build_opener(NoRedirect()).open(request, timeout=timeout)


def main_only_environment(repository, name, token):
    check_environment(repository, name, token, opener=no_redirect_open)


def api_json(url, token, opener=None):
    """GET a JSON object with a bearer token. Redirects are refused, so the token goes to one host only."""
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
    opener = no_redirect_open if opener is None else opener
    try:
        with opener(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def github_token(runner=subprocess.run):
    try:
        result = runner(["gh", "auth", "token", "--hostname", "github.com"], env=tool_environment(),
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False, timeout=30)
        token = result.stdout.decode("ascii").strip() if result.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
        token = ""
    if not re.fullmatch(r"[A-Za-z0-9_]{20,255}", token):
        raise BootstrapError("Could not get a github.com token from `gh`; sign in with `gh auth login`.")
    return token


def verify_repository(config, token, get=api_json, environment_checker=main_only_environment):
    """Secrets go only to the one pinned repository, and only if its environments are restricted to main."""
    found = get("{}/repos/{}".format(GITHUB, config["repository"]), token)
    if not found or found.get("id") != config["repository_id"] or found.get("full_name") != config["repository"]:
        raise BootstrapError("The GitHub repository is not the one pinned in the bootstrap settings.")
    try:
        for name in ENVIRONMENTS:
            environment_checker(config["repository"], name, token)
    except ArtifactError as exc:
        raise BootstrapError(str(exc))


def verify_minting_token(token, account, get=api_json):
    """The typed token must be active and see this account's token permissions.

    A read-only token passes too; Cloudflare then refuses the first creation, which changes nothing.
    """
    active = False
    for url in ("{}/user/tokens/verify".format(CLOUDFLARE), "{}/accounts/{}/tokens/verify".format(CLOUDFLARE, account)):
        found = get(url, token)
        active = active or bool(found and found.get("success") is True and isinstance(found.get("result"), dict)
                                and found["result"].get("status") == "active")
    groups = get("{}/accounts/{}/tokens/permission_groups".format(CLOUDFLARE, account), token)
    if not active or not groups or groups.get("success") is not True:
        raise BootstrapError("Cloudflare does not accept that token as an active token that may manage this "
                             "account's API tokens.")


def require_frozen(config, token, get=api_json):
    """Rotation needs automatic deploys switched off, so no merge can start a job on a token being replaced."""
    found = get("{}/repos/{}/actions/variables/DNS_DEPLOY_ENABLED".format(GITHUB, config["repository"]), token)
    if not found or found.get("value") != "false":
        raise BootstrapError("Set the repository variable DNS_DEPLOY_ENABLED to false before rotating.")


def require_idle(config, token, get=api_json):
    """Replacing tokens under a running job would fail it part-way, perhaps during an apply."""
    for status in ("in_progress", "queued", "waiting", "requested", "pending"):
        found = get("{}/repos/{}/actions/runs?status={}&per_page=1".format(GITHUB, config["repository"], status), token)
        count = found.get("total_count") if found else None
        if not isinstance(count, int) or isinstance(count, bool) or count != 0:
            raise BootstrapError("A workflow run is active, or run status could not be read. Wait for every "
                                 "run to finish, start no new one, then rotate.")


def prompt_for_minting_token(prompt=getpass.getpass):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            token = prompt("Cloudflare token that may create account tokens (input hidden): ").strip()
        except (getpass.GetPassWarning, EOFError):
            raise BootstrapError("The terminal cannot hide input, so the token was not read.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,200}", token):
        raise BootstrapError("That does not look like a Cloudflare API token.")
    return token


def require_tidy_directory():
    """Refuse to run beside files that could change what OpenTofu does, or beside a failed state."""
    unexpected = sorted(path.name for path in HERE.iterdir() if path.name not in EXPECTED_FILES)
    if unexpected:
        raise BootstrapError("Unexpected files in bootstrap/: {}. Variable and override files there would "
                             "outrank the verified settings; remove them.".format(", ".join(unexpected)))
    errored = HERE / ERRORED
    if errored.is_symlink():
        raise BootstrapError("bootstrap/errored.tfstate is a symlink; remove it.")
    return errored.exists()


def encryption_config(passphrase):
    """State and plan encryption for OpenTofu, supplied whole through TF_ENCRYPTION."""
    if not PASSPHRASE.fullmatch(passphrase):
        raise BootstrapError("The state passphrase is malformed.")
    return ('key_provider "pbkdf2" "bitwarden" {{\n  passphrase = "{}"\n}}\n'
            'method "aes_gcm" "credentials" {{\n  keys = key_provider.pbkdf2.bitwarden\n}}\n'
            'state {{\n  method   = method.aes_gcm.credentials\n  enforced = true\n}}\n'
            'plan {{\n  method   = method.aes_gcm.credentials\n  enforced = true\n}}\n').format(passphrase)


def child_environment(config, home, account=None, zones=None, rotation="1", minting_token=None, gh_token=None,
                      parent=None):
    """Exactly what OpenTofu and its provider plugins may see, built from nothing.

    `home` is an empty scratch directory with an empty CLI configuration. Provider plugins inherit this
    whole environment, so each provider can read the other's credential; both are pinned by checksum.
    """
    parent = os.environ if parent is None else parent
    if not ROTATION.fullmatch(rotation):
        raise BootstrapError("The rotation label is malformed.")
    environment = {name: parent[name] for name in PASSED_THROUGH if parent.get(name)}
    owner, _, name = config["repository"].partition("/")
    environment.update({
        "HOME": str(home), "TF_CLI_CONFIG_FILE": str(Path(home) / "tofu.rc"),
        "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_ACCESS_KEY_ID": config["bootstrap_access_key_id"],
        "AWS_SECRET_ACCESS_KEY": config["bootstrap_secret_access_key"],
        "TF_ENCRYPTION": encryption_config(config["state_passphrase"]),
        "TF_WORKSPACE": "default",
    })
    if account is not None:
        environment.update({
            "CLOUDFLARE_API_TOKEN": minting_token, "GITHUB_TOKEN": gh_token, "GITHUB_OWNER": owner,
            "TF_VAR_account_id": account, "TF_VAR_write_zone_ids": json.dumps(zones),
            "TF_VAR_state_bucket": config["dns_state_bucket"], "TF_VAR_state_key": config["dns_state_key"],
            "TF_VAR_repository": name, "TF_VAR_rotation": rotation,
        })
    return environment


def write_scratch(config, account, directory):
    """An empty CLI configuration, and backend settings that hold no credential but name the account."""
    (Path(directory) / "tofu.rc").write_text("", encoding="utf-8")
    path = Path(directory) / "backend.json"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as out:
        json.dump({"bucket": config["bootstrap_bucket"], "key": STATE_OBJECT, "region": "auto",
                   "endpoints": {"s3": "https://{}.r2.cloudflarestorage.com".format(account)},
                   "use_lockfile": True, "skip_credentials_validation": True, "skip_region_validation": True,
                   "skip_requesting_account_id": True, "skip_metadata_api_check": True,
                   "force_path_style": True}, out)
    return path


def tofu(arguments, environment, runner=subprocess.run, capture=False, cwd=None, send=None):
    """Run OpenTofu. Arguments never carry a secret; unless captured, the terminal stays attached."""
    options = {"stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL} if capture else {}
    if send is not None:
        options["input"] = send
    try:
        return runner(["tofu", *arguments], cwd=HERE if cwd is None else cwd, env=environment, check=False, **options)
    except OSError:
        raise BootstrapError("OpenTofu could not be started.")


def initialise(environment, backend, runner):
    started = tofu(["init", "-input=false", "-lockfile=readonly", "-reconfigure",
                    "-backend-config={}".format(backend)], environment, runner)
    if started.returncode != 0:
        raise BootstrapError("OpenTofu could not reach the credential state. Nothing was changed.")


def applied_rotation(environment, runner=subprocess.run):
    """The generation recorded in state, or None before the first apply. An unreadable state is an error."""
    result = tofu(["output", "-json"], environment, runner, capture=True)
    try:
        outputs = json.loads(result.stdout.decode("utf-8")) if result.returncode == 0 else None
    except (ValueError, AttributeError):
        outputs = None
    if not isinstance(outputs, dict):
        raise BootstrapError("The credential state could not be read. Check the passphrase and the state bucket key.")
    value = outputs.get("rotation", {}).get("value") if outputs else None
    if value is not None and (not isinstance(value, str) or not ROTATION.fullmatch(value)):
        raise BootstrapError("The credential state records a malformed rotation label.")
    return value


def recover(environment, scratch, runner):
    """Push the state a failed run left on disk.

    OpenTofu writes that file encrypted but cannot read it back with `state push`. So it is decrypted by
    `state pull` in a throwaway root and handed to `state push -` over a pipe: the plaintext exists only in
    memory, and what reaches the bucket is encrypted again.
    """
    reader = Path(scratch) / "reader"
    reader.mkdir(mode=0o700)
    (reader / "main.tf").write_text('terraform {\n  required_version = "= 1.13.2"\n}\n', encoding="utf-8")
    shutil.copyfile(HERE / ERRORED, reader / "terraform.tfstate")
    # Not initialised on purpose: reading state needs no provider, so nothing is downloaded here.
    pulled = tofu(["state", "pull"], environment, runner, capture=True, cwd=reader)
    if pulled.returncode != 0 or not pulled.stdout:
        raise BootstrapError("The failed state could not be decrypted. Check the passphrase.")
    pushed = tofu(["state", "push", "-"], environment, runner, send=pulled.stdout)
    if pushed.returncode == 0:
        (HERE / ERRORED).unlink()
        print("Recovered: the failed state is now the credential state.")
    return pushed.returncode


def copy_age_identity(config, identity, runner=subprocess.run):
    """Put the age identity into each environment through `gh`, on stdin."""
    for name in ENVIRONMENTS:
        try:
            result = runner(["gh", "secret", "set", "DNS_AGE_IDENTITY", "--env", name, "-R", config["repository"]],
                            input=identity.encode("ascii"), env=tool_environment(), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, check=False, timeout=60)
        except (OSError, subprocess.TimeoutExpired, UnicodeEncodeError):
            result = None
        if result is None or result.returncode != 0:
            raise BootstrapError("Could not set DNS_AGE_IDENTITY on {}.".format(name))
        print("Set DNS_AGE_IDENTITY on {}.".format(name))


def run(command, settings_id, identity_id, runner=subprocess.run, get=api_json, prompt=getpass.getpass,
        environment_checker=main_only_environment, now=None):
    failed_state = require_tidy_directory()
    config = read_settings(settings_id, runner)
    try:
        identity = fetch_identity(identity_id, runner)
    except CryptoError:
        raise BootstrapError("Could not read the age identity from Bitwarden Secrets Manager.")
    gh_token = github_token(runner)
    verify_repository(config, gh_token, get, environment_checker)
    account, zones = source_facts(config, identity, runner=runner)
    if command == "age-identity":
        copy_age_identity(config, identity, runner)
        return 0
    del identity
    if failed_state != (command == "recover"):
        raise BootstrapError("There is no failed state to recover." if command == "recover" else
                             "A failed run left bootstrap/errored.tfstate. Run `recover` before anything else.")
    with tempfile.TemporaryDirectory(prefix="dns-bootstrap-") as scratch:
        backend = write_scratch(config, account, scratch)
        if command == "recover":
            # Only the state bucket key and the passphrase are needed, so no Cloudflare token is asked for.
            environment = child_environment(config, scratch)
            initialise(environment, backend, runner)
            return recover(environment, scratch, runner)
        if command == "rotate":
            require_frozen(config, gh_token, get)
            require_idle(config, gh_token, get)
        minting_token = prompt_for_minting_token(prompt)
        verify_minting_token(minting_token, account, get)
        environment = child_environment(config, scratch, account, zones, "1", minting_token, gh_token)
        del minting_token
        initialise(environment, backend, runner)
        current = applied_rotation(environment, runner)
        if command == "rotate":
            stamp = (datetime.now(timezone.utc) if now is None else now).strftime("%Y%m%d%H%M%S")
            if current is None:
                raise BootstrapError("Nothing has been applied yet, so there is nothing to rotate. Run `apply`.")
            if stamp == current:
                raise BootstrapError("That generation was created this very second. Run `rotate` again.")
            # Again, as late as possible. A workflow dispatched by hand after this point is not caught.
            require_frozen(config, gh_token, get)
            require_idle(config, gh_token, get)
            environment["TF_VAR_rotation"] = stamp
        else:
            environment["TF_VAR_rotation"] = current or "1"
        return tofu(["plan" if command == "plan" else "apply", "-input=false"], environment, runner).returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("plan", "apply", "rotate", "recover", "age-identity"))
    parser.add_argument("--settings-secret-id", required=True, help="Bitwarden secret ID of the bootstrap settings JSON.")
    parser.add_argument("--identity-secret-id", required=True, help="Bitwarden secret ID of the age identity.")
    args = parser.parse_args(argv)
    try:
        return run(args.command, args.settings_secret_id, args.identity_secret_id)
    except BootstrapError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
