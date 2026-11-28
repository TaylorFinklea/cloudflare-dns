"""The pull-request gate, against real Git repositories: a bare `origin` and a runner checkout of main."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import pr_source, sealed_source
from scripts.cloudflare_dns import SafeError
from scripts.plan_artifact import ArtifactError

from support import IDENTITY, OWNER, REPOSITORY, REPOSITORY_ID


BUNDLE = pr_source.BUNDLE_PATH
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.test"}


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, env=GIT_ENV, check=True, capture_output=True, text=True).stdout.strip()


class PullRequestGateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.origin, self.work, self.runner = base / "origin.git", base / "work", base / "runner"
        git(base, "init", "-q", "--bare", "-b", "main", str(self.origin))
        git(base, "clone", "-q", str(self.origin), str(self.work))
        (self.work / "live").mkdir()
        (self.work / BUNDLE).write_bytes(b"sealed-v1")
        (self.work / "README.md").write_text("readme\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "base")
        git(self.work, "push", "-q", "origin", "HEAD:main")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(base, "clone", "-q", str(self.origin), str(self.runner))
        self.number = 0
        self.checked = []

    def pull(self, changes, symlink=False):
        """Publish a pull request branching from main with `changes` (path -> bytes, or None to delete)."""
        self.number += 1
        git(self.work, "checkout", "-q", "-B", "topic", self.base)
        for path, content in changes.items():
            target = self.work / path
            if content is None:
                target.unlink()
            elif symlink:
                target.unlink()
                target.symlink_to(content.decode())
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "change")
        head = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", "origin", "HEAD:refs/pull/{}/head".format(self.number))
        return head

    def context(self, head, **changes):
        context = {**IDENTITY, "GITHUB_EVENT_NAME": "pull_request_target", "GITHUB_REF": "refs/heads/main",
                   "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER, "GITHUB_RUN_ATTEMPT": "1",
                   "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID), "DNS_DEPLOY_ENABLED": "true",
                   "PR_NUMBER": str(self.number), "PR_HEAD_SHA": head, "PR_BASE_SHA": self.base,
                   "PR_BASE_REF": "main", "PR_AUTHOR": OWNER, "PR_HEAD_REPOSITORY_ID": str(REPOSITORY_ID)}
        context.update(changes)
        return context

    def gate(self, context):
        return pr_source.gate(context, self.runner,
                              environment_checker=lambda repo, name, token: self.checked.append((repo, name)))

    def test_pull_request_that_leaves_the_source_alone_needs_no_preview_whoever_opened_it(self):
        head = self.pull({"README.md": b"improved\n", "scripts/new.py": b"print()\n"})
        stranger = self.context(head, GITHUB_ACTOR="contributor", GITHUB_TRIGGERING_ACTOR="contributor",
                                PR_AUTHOR="contributor", PR_HEAD_REPOSITORY_ID="999", DNS_DEPLOY_ENABLED="false")
        self.assertIsNone(self.gate(stranger))
        self.assertEqual(self.checked, [])
        self.assertEqual(git(self.runner, "rev-parse", "HEAD"), self.base)
        self.assertEqual((self.runner / "README.md").read_text(), "readme\n")

    def test_owner_pull_request_changing_only_the_source_is_previewed_from_its_blob(self):
        head = self.pull({BUNDLE: b"sealed-v2"})
        pull = self.gate(self.context(head))
        self.assertEqual(pull, {"number": str(self.number), "head": head, "base": self.base})
        self.assertEqual(self.checked, [(REPOSITORY, "dns-preview")])
        self.assertEqual(pr_source.bundle_blob(pull, self.runner), b"sealed-v2")
        self.assertEqual((self.runner / BUNDLE).read_bytes(), b"sealed-v1")

    def test_source_change_is_refused_unless_it_is_the_owners_own_data_only_pull_request(self):
        head = self.pull({BUNDLE: b"sealed-v2"})
        for label, changes in {
            "fork": {"PR_HEAD_REPOSITORY_ID": "999"},
            "other author": {"PR_AUTHOR": "contributor"},
            "other actor": {"GITHUB_ACTOR": "contributor"},
            "re-run": {"GITHUB_RUN_ATTEMPT": "2"},
            "not targeting main": {"PR_BASE_REF": "release"},
            "wrong event": {"GITHUB_EVENT_NAME": "pull_request"},
            "other repository": {"GITHUB_REPOSITORY_ID": "42"},
        }.items():
            with self.subTest(label), self.assertRaisesRegex(SafeError, "only if the owner opened it"):
                self.gate(self.context(head, **changes))
        with self.assertRaisesRegex(SafeError, "disabled"):
            self.gate(self.context(head, DNS_DEPLOY_ENABLED="false"))
        self.assertEqual(self.checked, [])

        def environment_not_restricted(repo, name, token):
            raise ArtifactError("Environment branch policy is not restricted to main only.")

        with self.assertRaisesRegex(SafeError, "not restricted"):
            pr_source.gate(self.context(head), self.runner, environment_checker=environment_not_restricted)
        mixed = self.pull({BUNDLE: b"sealed-v3", "scripts/plan_policy.py": b"# weakened\n"})
        with self.assertRaisesRegex(SafeError, "that one file and nothing else"):
            self.gate(self.context(mixed))

    def test_pull_request_identity_must_be_well_formed_and_match_what_was_fetched(self):
        head = self.pull({BUNDLE: b"sealed-v2"})
        for changes in ({"PR_NUMBER": "1; rm -rf /"}, {"PR_NUMBER": ""}, {"PR_HEAD_SHA": "HEAD"},
                        {"PR_BASE_SHA": "main"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(SafeError, "missing or malformed"):
                self.gate(self.context(head, **changes))
        with self.assertRaisesRegex(SafeError, "not the commit this run was triggered for"):
            self.gate(self.context("f" * 40))
        with self.assertRaises(SafeError):
            self.gate(self.context(head, PR_NUMBER="999"))

    def test_bundle_must_be_a_regular_size_capped_file(self):
        deleted = self.pull({BUNDLE: None})
        pull = self.gate(self.context(deleted))
        with self.assertRaisesRegex(SafeError, "not a regular file"):
            pr_source.bundle_blob(pull, self.runner)
        linked = self.pull({BUNDLE: b"../README.md"}, symlink=True)
        pull = self.gate(self.context(linked))
        with self.assertRaisesRegex(SafeError, "not a regular file"):
            pr_source.bundle_blob(pull, self.runner)
        large = self.pull({BUNDLE: b"x" * 9000})
        pull = self.gate(self.context(large))
        with patch.object(sealed_source, "MAX_SOURCE_BYTES", 1024), self.assertRaisesRegex(SafeError, "size limit"):
            pr_source.bundle_blob(pull, self.runner)

    def test_executable_or_renamed_bundle_is_not_accepted_as_the_source(self):
        git(self.work, "checkout", "-q", "-B", "topic", self.base)
        os.chmod(self.work / BUNDLE, 0o755)
        git(self.work, "commit", "-q", "-am", "mode")
        self.number += 1
        git(self.work, "push", "-q", "origin", "HEAD:refs/pull/{}/head".format(self.number))
        pull = self.gate(self.context(git(self.work, "rev-parse", "HEAD")))
        with self.assertRaisesRegex(SafeError, "not a regular file"):
            pr_source.bundle_blob(pull, self.runner)
        git(self.work, "checkout", "-q", "-B", "topic", self.base)
        git(self.work, "mv", BUNDLE, "live/renamed.age")
        git(self.work, "commit", "-q", "-m", "rename")
        self.number += 1
        git(self.work, "push", "-q", "origin", "HEAD:refs/pull/{}/head".format(self.number))
        with self.assertRaisesRegex(SafeError, "that one file and nothing else"):
            self.gate(self.context(git(self.work, "rev-parse", "HEAD")))

    def test_changes_are_measured_from_where_the_branch_left_main_even_after_main_moves_or_is_merged_in(self):
        code_only = self.pull({"README.md": b"docs change\n"})
        code_number = self.number
        data_only = self.pull({BUNDLE: b"sealed-v2"})
        data_number = self.number
        # main advances: someone else's source change and a script land after both branches were cut.
        git(self.work, "checkout", "-q", "-B", "main-work", self.base)
        (self.work / BUNDLE).write_bytes(b"sealed-main-v2")
        (self.work / "tool.py").write_text("print()\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "main moves")
        git(self.work, "push", "-q", "origin", "HEAD:main")
        new_base = git(self.work, "rev-parse", "HEAD")
        git(self.runner, "pull", "-q", "origin", "main")
        self.number = code_number
        self.assertIsNone(self.gate(self.context(code_only, PR_BASE_SHA=new_base, PR_AUTHOR="contributor")))
        self.number = data_number
        self.assertEqual(self.gate(self.context(data_only, PR_BASE_SHA=new_base))["head"], data_only)
        # The code-only branch merges main in: main's own changes are not the pull request's changes.
        git(self.work, "checkout", "-q", "-B", "topic", code_only)
        git(self.work, "merge", "-q", "--no-edit", new_base)
        self.number = code_number + 10
        git(self.work, "push", "-q", "origin", "HEAD:refs/pull/{}/head".format(self.number))
        merged_head = git(self.work, "rev-parse", "HEAD")
        self.assertIsNone(self.gate(self.context(merged_head, PR_BASE_SHA=new_base, PR_AUTHOR="contributor")))

    def test_command_line_reports_the_decision_and_extracts_only_when_allowed(self):
        head = self.pull({BUNDLE: b"sealed-v2"})
        output, target = self.runner.parent / "output", self.runner.parent / "temp" / "pr.age"
        environment = {**self.context(head), "GITHUB_OUTPUT": str(output)}
        with patch.dict(os.environ, environment, clear=False), patch.object(pr_source, "check_environment"):
            previous = os.getcwd()
            os.chdir(self.runner)
            try:
                self.assertEqual(pr_source.main(["gate"]), 0)
                self.assertEqual(output.read_text(), "preview=true\n")
                self.assertEqual(pr_source.main(["extract", str(target)]), 0)
                self.assertEqual(target.read_bytes(), b"sealed-v2")
                with patch.dict(os.environ, {"PR_AUTHOR": "contributor"}):
                    self.assertEqual(pr_source.main(["extract", str(target)]), 2)
                    self.assertEqual(pr_source.main(["gate"]), 2)
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
