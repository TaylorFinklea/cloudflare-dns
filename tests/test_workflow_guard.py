import tempfile
import unittest
from pathlib import Path

from scripts.plan_artifact import ArtifactError
from scripts.workflow_guard import check

from unittest.mock import patch as _patch

from support import BUCKET, IDENTITY, OWNER, REPOSITORY, REPOSITORY_ID

_identity = _patch.dict("os.environ", IDENTITY)


def setUpModule():
    _identity.start()


def tearDownModule():
    _identity.stop()



class WorkflowGuardTests(unittest.TestCase):
    def context(self):
        return {**IDENTITY, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER,
                "GITHUB_RUN_ATTEMPT": "1", "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID), "GITHUB_TOKEN": "dummy"}

    def test_disabled_flag_fails_guard_and_does_not_enter_environment(self):
        called = []
        with self.assertRaises(ArtifactError):
            check(self.context(), {"DNS_AUTOMATION_ENABLED": "false"}, [], ["dns-plan"],
                  environment_checker=lambda *args: called.append(args))
        self.assertEqual(called, [])

    def test_missing_source_fails_before_environment_check(self):
        called = []
        with self.assertRaises(ArtifactError):
            check(self.context(), {"DNS_AUTOMATION_ENABLED": "true"}, ["missing-dns-source.json"], ["dns-plan"],
                  environment_checker=lambda *args: called.append(args))
        self.assertEqual(called, [])

    def test_guard_checks_only_requested_existing_environments(self):
        called = []
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source.json"
            source.write_text("{}", encoding="utf-8")
            check(self.context(), {"DNS_INVENTORY_ENABLED": "true"}, [str(source)], ["dns-plan"],
                  required_flag="DNS_INVENTORY_ENABLED",
                  environment_checker=lambda repo, name, token: called.append((repo, name, token)))
        self.assertEqual(called, [(REPOSITORY, "dns-plan", "dummy")])

    def test_guard_binds_the_expected_event(self):
        flags = {"DNS_DEPLOY_ENABLED": "true"}
        pushed = dict(self.context(), GITHUB_EVENT_NAME="push")
        check(pushed, flags, [], [], required_flag="DNS_DEPLOY_ENABLED", event="push")
        for context, event in ((self.context(), "push"), (pushed, "workflow_dispatch"), (pushed, "schedule")):
            with self.subTest(event=event), self.assertRaises(ArtifactError):
                check(context, flags, [], [], required_flag="DNS_DEPLOY_ENABLED", event=event)


if __name__ == "__main__":
    unittest.main()
