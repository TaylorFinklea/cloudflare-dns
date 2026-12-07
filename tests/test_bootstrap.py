"""The credentials-as-code wrapper, with Bitwarden, GitHub, Cloudflare and OpenTofu replaced by fakes."""

import contextlib
import getpass
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import warnings
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from bootstrap import run as bootstrap
from scripts.plan_artifact import ArtifactError


ACCOUNT, ZONE_A, ZONE_B, ZONE_OFF = "a" * 32, "b" * 32, "c" * 32, "d" * 32
IDENTITY = "AGE-SECRET-KEY-1" + "Q" * 58
MINTING = "cf_minting_token_0123456789abcdef"
GH_TOKEN = "gho_synthetic_token_0123456789"
SETTINGS = {
    "repository": "example-owner/cloudflare-dns", "repository_id": 123456789,
    "dns_state_bucket": "example-dns-state", "dns_state_key": "dns/production.tfstate",
    "bootstrap_bucket": "example-dns-credentials", "bootstrap_access_key_id": "1" * 32,
    "bootstrap_secret_access_key": "2" * 64, "state_passphrase": "P" * 40,
}
SECRETS = (MINTING, GH_TOKEN, SETTINGS["bootstrap_secret_access_key"], SETTINGS["state_passphrase"], IDENTITY)
SCOPE = {"format_version": 1, "records": {}, "ownership": {}, "account_scope": {"account_id": ACCOUNT, "zones": [
    {"id": ZONE_B, "disposition": "adopt"}, {"id": ZONE_A, "disposition": "adopt"},
    {"id": ZONE_OFF, "disposition": "outside_scope"}]}}
CIPHERTEXT = b"age-encryption.org/v1 synthetic ciphertext"
PARENT = {"PATH": "/usr/bin", "HOME": "/home/owner", "TERM": "xterm", "TF_CLI_ARGS": "-auto-approve", "TF_LOG": "TRACE",
          "TF_WORKSPACE": "other", "AWS_PROFILE": "personal", "CLOUDFLARE_API_KEY": "legacy", "TF_VAR_rotation": "9",
          "GH_TOKEN": "other-token", "GITHUB_TOKEN": "other-token", "GH_HOST": "github.example.com",
          "TF_CLI_CONFIG_FILE": "/home/owner/.tofurc"}


class Result:
    def __init__(self, returncode=0, stdout=b""):
        self.returncode, self.stdout = returncode, stdout


class Harness(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.here = Path(temp.name) / "bootstrap"
        self.here.mkdir()
        (self.here / "main.tf").write_text("")
        self.settings = dict(SETTINGS)
        self.commands, self.tofu_calls, self.gh_secret_calls, self.prompts = [], [], [], []
        self.tofu_codes, self.outputs, self.backend_seen, self.scratch_seen = {}, {}, None, None
        self.repository = {"id": SETTINGS["repository_id"], "full_name": SETTINGS["repository"]}
        self.active_runs, self.runs_now, self.token_status, self.deploys = [], {}, "active", "false"
        self.can_manage_tokens, self.environments_checked, self.fetch_code = True, [], 0
        self.source, self.origin, self.dirty, self.differs = SCOPE, "https://github.com/example-owner/cloudflare-dns.git", b"", 0
        for item in (patch.object(bootstrap, "HERE", self.here), patch.dict(os.environ, PARENT, clear=True),
                     patch.object(bootstrap, "decrypt_file", side_effect=self.decrypt)):
            item.start()
            self.addCleanup(item.stop)

    def decrypt(self, path, identity, limit):
        self.assertEqual((Path(path).read_bytes(), identity), (CIPHERTEXT, IDENTITY))
        if isinstance(self.source, Exception):
            raise self.source
        return json.dumps(self.source).encode()

    def git(self, arguments):
        main = "refs/remotes/origin/main"
        answers = {
            ("remote", "get-url", "origin"): Result(stdout=(self.origin + "\n").encode()),
            ("fetch", "--quiet", "origin", "+refs/heads/main:" + main): Result(self.fetch_code),
            ("status", "--porcelain", "--untracked-files=all", "--", "bootstrap"): Result(stdout=self.dirty),
            ("diff", "--quiet", main, "--", "bootstrap"): Result(self.differs),
            ("show", main + ":live/dns-source.json.age"): Result(stdout=CIPHERTEXT),
        }
        return answers[tuple(arguments)]

    def runner(self, command, **kwargs):
        self.commands.append(list(command))
        if command[:3] == ["bws", "secret", "get"]:
            value = json.dumps(self.settings) if command[3] == "settings-id" else IDENTITY
            return Result(stdout=json.dumps({"value": value}).encode())
        if command[0] in ("gh", "git"):
            self.assertEqual(kwargs["env"], {"PATH": "/usr/bin", "HOME": "/home/owner", "TERM": "xterm", "GH_HOST": "github.com"})
            self.assertNotIn("GIT_DIR", kwargs["env"])
        if command[0] == "git":
            self.assertEqual(Path(kwargs["cwd"]), bootstrap.ROOT)
            return self.git(command[1:])
        if command == ["gh", "auth", "token", "--hostname", "github.com"]:
            return Result(stdout=(GH_TOKEN + "\n").encode())
        if command[:3] == ["gh", "secret", "set"]:
            self.gh_secret_calls.append((command, kwargs.get("input")))
            return Result()
        if command[0] == "tofu":
            environment = dict(kwargs["env"])
            self.tofu_calls.append((command[1:], environment, Path(kwargs["cwd"]), kwargs.get("input")))
            home = Path(environment["HOME"])
            self.scratch_seen = (home, sorted(p.name for p in home.iterdir()), (home / "tofu.rc").read_text())
            for argument in command:
                if argument.startswith("-backend-config="):
                    path = Path(argument.split("=", 1)[1])
                    self.backend_seen = (json.loads(path.read_text()), stat.S_IMODE(path.stat().st_mode),
                                         stat.S_IMODE(path.parent.stat().st_mode), path)
            if command[1] == "output":
                return Result(self.tofu_codes.get("output", 0), json.dumps(self.outputs).encode())
            if command[1:3] == ["state", "pull"]:
                return Result(self.tofu_codes.get("pull", 0), b'{"decrypted": "state"}')
            if command[1:3] == ["state", "push"]:
                return Result(self.tofu_codes.get("push", 0))
            return Result(self.tofu_codes.get(command[1], 0))
        raise AssertionError(command)

    def get(self, url, token):
        if url.startswith("https://api.github.com/"):
            self.assertEqual(token, GH_TOKEN)
        if url.startswith("https://api.cloudflare.com/"):
            self.assertEqual(token, MINTING)
        if url == "https://api.github.com/repos/" + SETTINGS["repository"]:
            return self.repository
        if url.endswith("/actions/variables/DNS_DEPLOY_ENABLED"):
            return {"name": "DNS_DEPLOY_ENABLED", "value": self.deploys}
        if "/actions/runs?status=" in url:
            status = url.split("status=")[1].split("&")[0]
            if status == "in_progress":  # the first query of each idle check: one entry describes one check
                self.runs_now = self.active_runs.pop(0) if self.active_runs else {}
            return {"total_count": self.runs_now.get(status, 0)}
        if url.endswith("/user/tokens/verify"):
            return {"success": False}
        if url.endswith("/accounts/{}/tokens/verify".format(ACCOUNT)):
            return {"success": True, "result": {"status": self.token_status}}
        if url.endswith("/accounts/{}/tokens/permission_groups".format(ACCOUNT)):
            return {"success": self.can_manage_tokens, "result": []}
        raise AssertionError(url)

    def prompt(self, text):
        self.prompts.append(text)
        return MINTING

    def go(self, command, **overrides):
        options = {"runner": self.runner, "get": self.get, "prompt": self.prompt,
                   "environment_checker": lambda repo, name, token: self.environments_checked.append((repo, name)),
                   "now": datetime(2026, 12, 7, 9, 30, 15, tzinfo=timezone.utc)}
        options.update(overrides)
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                return bootstrap.run(command, "settings-id", "identity-id", **options)
        finally:
            self.assert_no_secret(out.getvalue() + err.getvalue())

    def assert_no_secret(self, text):
        for secret in SECRETS:
            self.assertNotIn(secret, text)

    def refused(self, pattern, command="apply", **overrides):
        with self.assertRaisesRegex(bootstrap.BootstrapError, pattern) as raised:
            self.go(command, **overrides)
        self.assert_no_secret(str(raised.exception))

    def steps(self):
        return [" ".join(call[0][:2]) if call[0][0] == "state" else call[0][0] for call in self.tofu_calls]


class ApplyTests(Harness):
    def test_first_apply_initialises_reads_state_then_applies_generation_one(self):
        self.assertEqual(self.go("apply"), 0)
        self.assertEqual(self.steps(), ["init", "output", "apply"])
        init, _output, apply = self.tofu_calls
        self.assertEqual(init[0][:4], ["init", "-input=false", "-lockfile=readonly", "-reconfigure"])
        self.assertEqual(apply[0], ["apply", "-input=false"])
        self.assertTrue(all(call[2] == self.here for call in self.tofu_calls))
        environment = apply[1]
        self.assertEqual(set(environment), {
            "PATH", "TERM", "HOME", "TF_CLI_CONFIG_FILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
            "CLOUDFLARE_API_TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "GITHUB_OWNER",
            "TF_ENCRYPTION", "TF_WORKSPACE", "TF_VAR_account_id", "TF_VAR_write_zone_ids", "TF_VAR_state_bucket",
            "TF_VAR_state_key", "TF_VAR_repository", "TF_VAR_rotation"})
        self.assertEqual(environment["CLOUDFLARE_API_TOKEN"], MINTING)
        self.assertEqual((environment["AWS_ACCESS_KEY_ID"], environment["AWS_SECRET_ACCESS_KEY"]), ("1" * 32, "2" * 64))
        self.assertEqual((environment["GITHUB_TOKEN"], environment["GITHUB_OWNER"]), (GH_TOKEN, "example-owner"))
        self.assertEqual((environment["TF_WORKSPACE"], environment["TF_VAR_rotation"]), ("default", "1"))
        self.assertEqual(json.loads(environment["TF_VAR_write_zone_ids"]), [ZONE_A, ZONE_B])
        self.assertEqual((environment["TF_VAR_account_id"], environment["TF_VAR_repository"]), (ACCOUNT, "cloudflare-dns"))
        self.assertEqual((environment["TF_VAR_state_bucket"], environment["TF_VAR_state_key"]),
                         ("example-dns-state", "dns/production.tfstate"))
        self.assertIn('passphrase = "{}"'.format("P" * 40), environment["TF_ENCRYPTION"])
        self.assertEqual(self.environments_checked, [(SETTINGS["repository"], name) for name in bootstrap.ENVIRONMENTS])
        self.assertEqual(len(self.prompts), 1)

    def test_opentofu_sees_an_empty_home_and_none_of_the_callers_overrides(self):
        self.assertEqual(self.go("apply"), 0)
        environment = self.tofu_calls[-1][1]
        home, contents, cli_config = self.scratch_seen
        self.assertNotEqual(environment["HOME"], "/home/owner")
        self.assertEqual((contents, cli_config), (["backend.json", "tofu.rc"], ""))
        self.assertEqual(environment["TF_CLI_CONFIG_FILE"], str(home / "tofu.rc"))
        self.assertEqual((environment["AWS_CONFIG_FILE"], environment["AWS_SHARED_CREDENTIALS_FILE"]), (os.devnull, os.devnull))
        for inherited in ("TF_CLI_ARGS", "TF_LOG", "AWS_PROFILE", "CLOUDFLARE_API_KEY", "GH_TOKEN", "GH_HOST"):
            self.assertNotIn(inherited, environment)
        self.assertEqual((environment["TF_WORKSPACE"], environment["GITHUB_TOKEN"]), ("default", GH_TOKEN))

    def test_no_secret_ever_appears_in_an_argument_or_survives_in_a_file(self):
        self.assertEqual(self.go("apply"), 0)
        arguments = " ".join(argument for command in self.commands for argument in command)
        self.assert_no_secret(arguments)
        config, file_mode, directory_mode, path = self.backend_seen
        self.assertEqual((file_mode, directory_mode), (0o600, 0o700))
        self.assertFalse(path.exists() or path.parent.exists())
        self.assertEqual(config, {
            "bucket": "example-dns-credentials", "key": "cloudflare-dns/credentials.tfstate", "region": "auto",
            "endpoints": {"s3": "https://{}.r2.cloudflarestorage.com".format(ACCOUNT)}, "use_lockfile": True,
            "skip_credentials_validation": True, "skip_region_validation": True, "skip_requesting_account_id": True,
            "skip_metadata_api_check": True, "force_path_style": True})
        self.assert_no_secret(json.dumps(config))
        self.assertEqual([p.name for p in self.here.iterdir()], ["main.tf"])

    def test_plain_apply_keeps_the_generation_recorded_in_state(self):
        self.outputs = {"rotation": {"value": "20261115080000", "type": "string", "sensitive": False}}
        for command in ("plan", "apply"):
            self.tofu_calls.clear()
            self.assertEqual(self.go(command), 0)
            self.assertEqual(self.tofu_calls[-1][0], [command, "-input=false"])
            self.assertEqual(self.tofu_calls[-1][1]["TF_VAR_rotation"], "20261115080000")

    def test_opentofu_exit_status_is_returned(self):
        self.tofu_codes["apply"] = 1
        self.assertEqual(self.go("apply"), 1)

    def test_scope_comes_from_the_pinned_repositorys_main_and_this_directory_must_match_it(self):
        with patch.dict(os.environ, {"GIT_DIR": "/elsewhere/.git"}):
            self.assertEqual(self.go("plan"), 0)
        main = "refs/remotes/origin/main"
        git_commands = [command[1:] for command in self.commands if command[0] == "git"]
        self.assertEqual(git_commands, [
            ["remote", "get-url", "origin"], ["fetch", "--quiet", "origin", "+refs/heads/main:" + main],
            ["status", "--porcelain", "--untracked-files=all", "--", "bootstrap"],
            ["diff", "--quiet", main, "--", "bootstrap"], ["show", main + ":live/dns-source.json.age"]])
        for accepted in ("git@github.com:example-owner/cloudflare-dns.git", "https://github.com/example-owner/cloudflare-dns",
                         "ssh://git@github.com/example-owner/cloudflare-dns.git"):
            self.origin = accepted
            self.assertEqual(self.go("plan"), 0)
        for other in ("https://github.com/someone-else/cloudflare-dns.git", "https://github.com/example-owner/cloudflare-dns-fork",
                      "https://evil.example/example-owner/cloudflare-dns.git", ""):
            self.origin = other
            with self.subTest(origin=other):
                self.refused("origin is not the repository pinned")
        self.origin = "https://github.com/example-owner/cloudflare-dns.git"
        self.fetch_code = 1
        self.refused("Could not fetch main")
        self.fetch_code = 0
        self.dirty = b"?? bootstrap/tests/extra.tftest.hcl\n"
        self.refused("differs from origin/main")
        self.dirty, self.differs = b"", 1
        self.refused("differs from origin/main")
        self.differs = 0
        self.source = bootstrap.CryptoError("age decryption failed; the artifact or identity is wrong.")
        self.refused("could not be opened")
        self.source = dict(SCOPE, account_scope={"account_id": ACCOUNT, "zones": [{"id": ZONE_OFF, "disposition": "outside_scope"}]})
        self.refused("does not name an account and its adopted zones")
        self.source = {"format_version": 1, "records": {}}
        self.refused("could not be opened")


class RotateTests(Harness):
    def setUp(self):
        super().setUp()
        self.outputs = {"rotation": {"value": "1"}}

    def test_rotate_applies_a_new_generation_to_the_second(self):
        self.assertEqual(self.go("rotate"), 0)
        self.assertEqual(self.tofu_calls[-1][0], ["apply", "-input=false"])
        self.assertEqual(self.tofu_calls[-1][1]["TF_VAR_rotation"], "20261207093015")
        self.outputs = {"rotation": {"value": "20261207093015"}}
        self.tofu_calls.clear()
        self.refused("this very second", "rotate")
        self.assertNotIn("apply", self.steps())

    def test_rotate_needs_deploys_frozen_and_no_run_active_before_and_just_before_applying(self):
        self.deploys = "true"
        self.refused("DNS_DEPLOY_ENABLED to false", "rotate")
        self.assertEqual((self.tofu_calls, self.prompts), ([], []))
        self.deploys = "false"
        self.active_runs = [{"queued": 1}]
        self.refused("workflow run is active", "rotate")
        self.assertEqual((self.tofu_calls, self.prompts), ([], []))
        # Idle at the first check, but a run starts while the owner types the token.
        self.active_runs = [{}, {"in_progress": 1}]
        self.refused("workflow run is active", "rotate")
        self.assertEqual(self.steps(), ["init", "output"])
        # Deploys are switched back on while the owner types the token.
        self.tofu_calls.clear()
        answers = iter(["false", "true"])
        original = self.get
        self.refused("DNS_DEPLOY_ENABLED to false", "rotate", get=lambda url, token: (
            {"value": next(answers)} if url.endswith("/DNS_DEPLOY_ENABLED") else original(url, token)))
        self.assertEqual(self.steps(), ["init", "output"])
        self.refused("could not be read", "rotate",
                     get=lambda url, token: None if "actions/runs" in url else self.get(url, token))

    def test_rotate_before_any_apply_is_refused(self):
        self.outputs = {}
        self.refused("nothing to rotate", "rotate")
        self.assertNotIn("apply", self.steps())


class RefusalTests(Harness):
    def test_settings_must_be_complete_well_formed_and_use_a_separate_bucket(self):
        bad = {"repository": "no-owner", "repository_id": "123", "dns_state_bucket": "Bad_Bucket",
               "dns_state_key": "state.json", "bootstrap_bucket": SETTINGS["dns_state_bucket"],
               "bootstrap_access_key_id": "short", "bootstrap_secret_access_key": "x" * 64,
               "state_passphrase": 'short"}'}
        for field, value in bad.items():
            self.settings = dict(SETTINGS, **{field: value})
            with self.subTest(field=field):
                self.refused("incomplete or malformed")
        for key in ("history/old.tfstate", "probe/x.tfstate", "a/../b.tfstate", "a//b.tfstate"):
            self.settings = dict(SETTINGS, dns_state_key=key)
            with self.subTest(key=key):
                self.refused("incomplete or malformed")
        for field in SETTINGS:
            self.settings = {key: value for key, value in SETTINGS.items() if key != field}
            with self.subTest(missing=field):
                self.refused("incomplete or malformed")
        for other in (dict(SETTINGS, extra="x"), dict(SETTINGS, repository_id=True), [SETTINGS], "text"):
            self.settings = other
            with self.subTest(other=str(other)[:20]):
                self.refused("incomplete or malformed|Could not read")
        self.assertEqual((self.tofu_calls, self.prompts), ([], []))

    def test_stray_variable_or_override_files_stop_the_run(self):
        for name in ("terraform.tfvars", "local.auto.tfvars", "override.tf", "extra_override.tf.json", "notes.txt"):
            (self.here / name).write_text("")
            with self.subTest(name=name):
                self.refused("Unexpected files in bootstrap/: {}".format(name))
            (self.here / name).unlink()
        self.assertEqual(self.commands, [])

    def test_wrong_repository_or_unrestricted_environment_stops_before_any_token_is_asked_for(self):
        self.repository = {"id": 999, "full_name": SETTINGS["repository"]}
        self.refused("not the one pinned")
        self.repository = {"id": SETTINGS["repository_id"], "full_name": "someone/else"}
        self.refused("not the one pinned")
        self.repository = {"id": SETTINGS["repository_id"], "full_name": SETTINGS["repository"]}

        def unrestricted(repo, name, token):
            raise ArtifactError("Environment branch policy is not restricted to main only.")

        self.refused("not restricted to main", environment_checker=unrestricted)
        self.assertEqual((self.tofu_calls, self.prompts), ([], []))

    def test_minting_token_must_be_hidden_plausible_active_and_able_to_manage_account_tokens(self):
        def echoing(text):
            warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning)
            return MINTING

        self.refused("cannot hide input", prompt=echoing)
        self.refused("does not look like", prompt=lambda text: "short")
        self.refused("does not look like", prompt=lambda text: MINTING + "\nX")
        self.token_status = "expired"
        self.refused("does not accept that token")
        self.token_status, self.can_manage_tokens = "active", False
        self.refused("does not accept that token")
        self.assertEqual(self.tofu_calls, [])

    def test_unreachable_or_unreadable_state_stops_before_plan_or_apply(self):
        self.tofu_codes["init"] = 1
        self.refused("could not reach the credential state")
        self.tofu_codes = {"output": 1}
        self.refused("state could not be read")
        self.tofu_codes = {}
        self.outputs = {"rotation": {"value": "bad label!"}}
        self.refused("malformed rotation")
        self.assertNotIn("apply", self.steps())


class RecoverTests(Harness):
    def test_failed_state_blocks_everything_until_it_is_recovered_through_a_pipe(self):
        (self.here / "errored.tfstate").write_bytes(b"encrypted-bytes")
        for command in ("plan", "apply", "rotate"):
            with self.subTest(command=command):
                self.refused("Run `recover`", command)
        self.assertEqual((self.tofu_calls, self.prompts), ([], []))
        self.assertEqual(self.go("recover"), 0)
        self.assertEqual(self.steps(), ["init", "state pull", "state push"])
        backend_init, pull, push = self.tofu_calls
        self.assertEqual((backend_init[2], push[2]), (self.here, self.here))
        self.assertNotEqual(pull[2], self.here)
        self.assertEqual((push[0], push[3]), (["state", "push", "-"], b'{"decrypted": "state"}'))
        for call in self.tofu_calls:
            self.assertNotIn("CLOUDFLARE_API_TOKEN", call[1])
            self.assertNotIn("GITHUB_TOKEN", call[1])
            self.assertIn("TF_ENCRYPTION", call[1])
        self.assertEqual(self.prompts, [])
        self.assertFalse((self.here / "errored.tfstate").exists())
        self.assertFalse(pull[2].exists())
        self.refused("no failed state to recover", "recover")

    def test_failed_push_or_unreadable_state_keeps_the_file(self):
        for step, pattern in (("push", None), ("pull", "could not be decrypted")):
            (self.here / "errored.tfstate").write_bytes(b"encrypted-bytes")
            self.tofu_codes = {step: 1}
            with self.subTest(step=step):
                if pattern:
                    self.refused(pattern, "recover")
                else:
                    self.assertEqual(self.go("recover"), 1)
                self.assertTrue((self.here / "errored.tfstate").exists())
        (self.here / "errored.tfstate").unlink()
        (self.here / "errored.tfstate").symlink_to(self.here / "missing")
        self.refused("is a symlink", "recover")


class AgeIdentityTests(Harness):
    def test_identity_goes_to_each_environment_on_stdin_only(self):
        (self.here / "errored.tfstate").write_bytes(b"encrypted-bytes")  # unrelated to this command
        self.assertEqual(self.go("age-identity"), 0)
        self.assertEqual([call[0] for call in self.gh_secret_calls], [
            ["gh", "secret", "set", "DNS_AGE_IDENTITY", "--env", name, "-R", SETTINGS["repository"]]
            for name in bootstrap.ENVIRONMENTS])
        self.assertTrue(all(sent == IDENTITY.encode() for _command, sent in self.gh_secret_calls))
        self.assert_no_secret(" ".join(argument for command in self.commands for argument in command))
        self.assertEqual((self.tofu_calls, self.prompts), ([], []))

    def test_identity_that_does_not_open_the_reviewed_source_is_not_distributed(self):
        self.source = bootstrap.CryptoError("age decryption failed; the artifact or identity is wrong.")
        self.refused("could not be opened", "age-identity")
        self.assertEqual(self.gh_secret_calls, [])


class RequestTests(unittest.TestCase):
    def test_bearer_requests_never_follow_a_redirect(self):
        seen = []

        class Redirecting:
            def open(self, request, timeout):
                seen.append(request)
                raise bootstrap.urllib.error.HTTPError(request.full_url, 302, "Found", {"Location": "https://evil.example/"}, None)

        with patch.object(bootstrap.urllib.request, "build_opener", return_value=Redirecting()) as build:
            self.assertIsNone(bootstrap.api_json("https://api.github.com/repos/o/r", "token-value"))
            self.assertIsInstance(build.call_args[0][0], bootstrap.NoRedirect)
            self.assertEqual(len(seen), 1)
            self.assertEqual(seen[0].get_header("Authorization"), "Bearer token-value")
            # The environment check carries the same token and must refuse redirects too.
            with self.assertRaises(ArtifactError):
                bootstrap.main_only_environment("example-owner/cloudflare-dns", "dns-plan", "token-value")
            self.assertEqual(len(seen), 2)
            self.assertIn("/environments/dns-plan", seen[1].full_url)

    def test_main_prints_only_the_error_and_exits_two(self):
        err = io.StringIO()
        with patch.object(bootstrap, "run", side_effect=bootstrap.BootstrapError("explained")), contextlib.redirect_stderr(err):
            self.assertEqual(bootstrap.main(["plan", "--settings-secret-id", "a", "--identity-secret-id", "b"]), 2)
        self.assertEqual(err.getvalue(), "error: explained\n")


class StaticTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1]

    def test_root_enforces_encryption_and_pins_everything(self):
        versions = (self.ROOT / "bootstrap" / "versions.tf").read_text()
        compact = "".join(versions.split())
        self.assertIn("state{enforced=true}", compact)
        self.assertIn("plan{enforced=true}", compact)
        self.assertIn('backend"s3"{}', compact)
        for pin in ('required_version="=1.13.2"', 'version="=5.28.1"', 'version="=6.13.0"'):
            self.assertIn(pin, compact)
        self.assertNotRegex(versions, r"passphrase\s*=")  # the key material is never in a tracked file
        self.assertTrue((self.ROOT / "bootstrap" / ".terraform.lock.hcl").is_file())

    def test_tokens_are_replaced_not_renamed_and_new_ones_exist_before_old_ones_go(self):
        main = (self.ROOT / "bootstrap" / "main.tf").read_text()
        token = main[main.index('resource "cloudflare_account_token" "ci"'):main.index('resource "github_actions_environment_secret"')]
        self.assertRegex(token, r"create_before_destroy\s*=\s*true")
        self.assertRegex(token, r"replace_triggered_by\s*=\s*\[terraform_data\.rotation\]")
        self.assertIn('resource "terraform_data" "rotation"', main)

    def test_committed_directory_holds_only_what_the_wrapper_expects(self):
        tracked = subprocess.run(["git", "ls-files", "bootstrap"], cwd=self.ROOT, capture_output=True, text=True).stdout.split()
        top_level = {Path(name).parts[1] for name in tracked}
        self.assertTrue(top_level and top_level <= bootstrap.EXPECTED_FILES, top_level)

    def test_no_workflow_runs_the_bootstrap_root_with_credentials(self):
        workflows = {path.name: path.read_text() for path in (self.ROOT / ".github" / "workflows").glob("*.y*ml")}
        self.assertEqual([name for name, text in workflows.items() if "bootstrap" in text], ["validate.yml"])
        validate = workflows["validate.yml"]
        self.assertNotIn("secrets", validate)
        self.assertNotIn("environment:", validate)
        lines = [line.strip() for line in validate.splitlines() if "bootstrap" in line]
        self.assertEqual(lines, ["tofu -chdir=bootstrap init -backend=false -input=false -lockfile=readonly",
                                 "tofu -chdir=bootstrap validate -no-color", "tofu -chdir=bootstrap test -no-color"])


@unittest.skipUnless(shutil.which("tofu"), "tofu is not installed")
class RealOpenTofuTests(unittest.TestCase):
    ROOT_CONFIG = ('terraform {\n  required_version = "= 1.13.2"\n  encryption {\n    state {\n      enforced = true\n    }\n'
                   '    plan {\n      enforced = true\n    }\n  }\n}\n\n'
                   'resource "terraform_data" "marker" {\n  input = "plaintext-marker-value"\n}\n')

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.scratch = self.base / "scratch"
        self.scratch.mkdir(mode=0o700)
        (self.scratch / "tofu.rc").write_text("")
        self.environment = bootstrap.child_environment(SETTINGS, self.scratch, parent={"PATH": os.environ["PATH"]})

    def tofu(self, work, *arguments, encrypted=True, passphrase=None):
        environment = dict(self.environment)
        if not encrypted:
            del environment["TF_ENCRYPTION"]
        if passphrase:
            environment["TF_ENCRYPTION"] = bootstrap.encryption_config(passphrase)
        return subprocess.run(["tofu", *arguments, "-no-color"], cwd=work, env=environment, capture_output=True, text=True)

    def root(self, name):
        work = self.base / name
        work.mkdir()
        (work / "main.tf").write_text(self.ROOT_CONFIG)
        self.assertEqual(self.tofu(work, "init", "-input=false").returncode, 0)
        return work

    def test_wrapper_environment_encrypts_state_and_nothing_is_written_without_the_key(self):
        work = self.root("plain")
        self.assertEqual(self.tofu(work, "validate", encrypted=False).returncode, 0)
        self.assertNotEqual(self.tofu(work, "apply", "-auto-approve", "-input=false", encrypted=False).returncode, 0)
        self.assertFalse((work / "terraform.tfstate").exists())
        applied = self.tofu(work, "apply", "-auto-approve", "-input=false")
        self.assertEqual(applied.returncode, 0, applied.stderr[-400:])
        state = (work / "terraform.tfstate").read_text()
        self.assertNotIn("plaintext-marker-value", state)
        self.assertIn("encrypted_data", json.loads(state))
        self.assertIn("plaintext-marker-value", self.tofu(work, "show").stdout)
        self.assertNotEqual(self.tofu(work, "show", passphrase="W" * 40).returncode, 0)
        self.assertNotEqual(self.tofu(work, "show", encrypted=False).returncode, 0)

    def test_apply_still_asks_for_approval_with_input_disabled(self):
        work = self.root("approval")
        declined = subprocess.run(["tofu", "apply", "-input=false", "-no-color"], cwd=work, env=self.environment,
                                  input="no\n", capture_output=True, text=True)
        self.assertIn("Only 'yes' will be accepted", declined.stdout)
        self.assertNotEqual(declined.returncode, 0)
        self.assertFalse((work / "terraform.tfstate").exists())

    def test_recover_pushes_an_encrypted_failed_state_that_state_push_alone_cannot_read(self):
        producer = self.root("producer")
        self.assertEqual(self.tofu(producer, "apply", "-auto-approve", "-input=false").returncode, 0)
        here = self.root("here")
        shutil.copyfile(producer / "terraform.tfstate", here / "errored.tfstate")
        direct = self.tofu(here, "state", "push", "errored.tfstate")
        self.assertNotEqual(direct.returncode, 0)
        self.assertIn("encrypted", direct.stderr)
        out = io.StringIO()
        with patch.object(bootstrap, "HERE", here), contextlib.redirect_stdout(out):
            self.assertEqual(bootstrap.recover(self.environment, self.scratch, subprocess.run), 0)
        self.assertFalse((here / "errored.tfstate").exists())
        self.assertNotIn("plaintext-marker-value", (here / "terraform.tfstate").read_text())
        self.assertIn("plaintext-marker-value", self.tofu(here, "show").stdout)
        self.assertIn("No changes", self.tofu(here, "plan", "-input=false").stdout)

    def test_malformed_passphrase_never_reaches_the_configuration(self):
        for bad in ("short", "has space" * 5, 'quote"' * 8, "back\\slash" * 4, "dollar${x}" * 4, "new\nline" * 5):
            with self.subTest(bad=bad[:12]), self.assertRaises(bootstrap.BootstrapError):
                bootstrap.encryption_config(bad)


if __name__ == "__main__":
    unittest.main()
