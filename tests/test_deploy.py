"""Preview on a pull request, then plan and apply on the push that merges it, through the real runners."""

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts import pipeline
from scripts.cloudflare_dns import SafeError
from scripts.plan_artifact import ArtifactError

from support import BUCKET, IDENTITY, OWNER, REPOSITORY, REPOSITORY_ID, git_stage_all
from test_pipeline import (ACCOUNT, ADDRESS_NEW, ADDRESS_OLD, AGE_IDENTITY, FakeR2, ZONE, change, fake_decrypt,
                           fake_encrypt, fixtures, plan)


BASE_SHA, MERGE_SHA, PR_HEAD_SHA = "b" * 40, "c" * 40, "e" * 40
PR_NUMBER = 7
PREVIEW_RUN, DEPLOY_RUN = 55, 99
PREVIEW_WORKFLOW, DEPLOY_WORKFLOW = 6, 8
BINARY = b"\x00\xffsynthetic saved plan\x80"
CHANGING = plan(change(ADDRESS_NEW, ["create"]), change(ADDRESS_OLD, ["no-op"]))


def archive_of(private):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in ("dns.tfplan.age", "manifest.json.age"):
            archive.writestr(name, (private / name).read_bytes())
    data = buffer.getvalue()
    return data, "sha256:" + hashlib.sha256(data).hexdigest()


class DeployOnMergeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "repo"
        self.outside = Path(temp.name) / "runner-temp"
        self.outside.mkdir()
        (self.root / "live").mkdir(parents=True)
        (self.root / "scripts").mkdir()
        (self.root / ".github" / "workflows").mkdir(parents=True)
        for name in ("versions.tf", "backend.tf", ".terraform.lock.hcl"):
            (self.root / name).write_bytes((pipeline.ROOT / name).read_bytes())
        (self.root / "scripts" / "plan_policy.py").write_bytes((pipeline.ROOT / "scripts" / "plan_policy.py").read_bytes())
        (self.root / ".github" / "workflows" / "dns-deploy.yml").write_text("name: synthetic\n")
        (self.root / ".gitignore").write_text(".private/\n")
        self.snapshot, scope, ownership, source = fixtures()
        bundle = json.dumps({"format_version": 1, "records": source, "ownership": ownership,
                             "account_scope": scope}).encode()
        self.sealed = b"age-test:" + bundle[::-1]
        (self.root / "live" / "dns-source.json.age").write_bytes(self.sealed)
        git_stage_all(self.root)
        self.private = self.root / ".private" / "pipeline"
        self.state = {"lineage": "synthetic-lineage", "serial": 1, "resources": [{"mode": "managed",
            "type": "cloudflare_dns_record", "name": "old", "instances": [{"attributes": {"id": "old-id", "zone_id": ZONE}}]}]}
        self.client = FakeR2(json.dumps(self.state).encode())
        self.plan_json = CHANGING
        self.commands = []
        self.github_output = self.outside / "output"
        self.summary = self.outside / "summary"
        self.preview_artifacts = []
        self.preview_run = self.run_record(PREVIEW_RUN, "pull_request_target", PREVIEW_WORKFLOW, BASE_SHA,
                                    status="completed", conclusion="success", head_branch="owner-branch")
        self.deploy_run = self.run_record(DEPLOY_RUN, "push", DEPLOY_WORKFLOW, MERGE_SHA)
        self.main_sha = MERGE_SHA
        self.archives = {}
        self.plan_artifact = None
        self.history, self.jobs, self.compare_status, self.preview_runs = [], {}, "identical", []
        self.pull_record = {"merged": True, "head": {"sha": PR_HEAD_SHA, "repo": {"id": REPOSITORY_ID}},
                            "user": {"login": OWNER},
                            "base": {"ref": "main", "repo": {"id": REPOSITORY_ID}}, "merge_commit_sha": MERGE_SHA}

    @staticmethod
    def run_record(run_id, event, workflow_id, sha, status="in_progress", conclusion=None, head_branch="main"):
        return {"id": run_id, "event": event, "head_branch": head_branch, "head_sha": sha, "run_attempt": 1,
                "status": status, "conclusion": conclusion, "workflow_id": workflow_id,
                "actor": {"login": OWNER}, "triggering_actor": {"login": OWNER},
                "repository": {"id": REPOSITORY_ID}}

    def env(self, event, run_id, sha, **extra):
        return {**IDENTITY, "GITHUB_EVENT_NAME": event, "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": OWNER,
                "GITHUB_TRIGGERING_ACTOR": OWNER, "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID), "GITHUB_RUN_ID": str(run_id), "GITHUB_SHA": sha,
                "GITHUB_TOKEN": "synthetic", "CLOUDFLARE_API_TOKEN": "read-token", "AWS_ACCESS_KEY_ID": "synthetic",
                "AWS_SECRET_ACCESS_KEY": "synthetic", "R2_ACCOUNT_ID": ACCOUNT, "R2_STATE_BUCKET": BUCKET,
                "R2_STATE_KEY": "dns/production.tfstate", "TF_WORKSPACE": "default", "DNS_AGE_IDENTITY": AGE_IDENTITY,
                "GITHUB_OUTPUT": str(self.github_output), "GITHUB_STEP_SUMMARY": str(self.summary), **extra}

    def tofu(self, command, cwd, log_path, env=None):
        self.commands.append(command[1])
        self.assertNotIn("DNS_AGE_IDENTITY", os.environ)
        self.assertNotIn("DNS_AGE_IDENTITY", env or {})
        if command[1] == "plan":
            self.plan_flags = [arg for arg in command if arg.startswith("-lock")]
            Path(next(arg[5:] for arg in command if arg.startswith("-out="))).write_bytes(BINARY)
        elif command[1] == "show":
            log_path.write_text(json.dumps(self.plan_json))
        elif command[1] == "apply":
            self.assertEqual(Path(command[-1]).read_bytes(), BINARY)
            self.assertEqual(env["CLOUDFLARE_API_TOKEN"], "write-token")
            self.client.raw = json.dumps({**self.state, "serial": 2}).encode()

    def api(self, path, _token):
        if "actions/workflows/dns-deploy.yml/runs?" in path:
            return {"workflow_runs": self.history}
        if "/jobs?filter=all&per_page=100&page=" in path:
            jobs, page = self.jobs[int(path.split("/runs/")[1].split("/")[0])], int(path.rsplit("=", 1)[1])
            if not isinstance(jobs, list):
                return jobs
            numbered = [{"id": index + 1, **job} for index, job in enumerate(jobs)]
            return {"total_count": len(jobs), "jobs": numbered[(page - 1) * 100:page * 100]}
        if path.endswith("pulls/{}".format(PR_NUMBER)):
            return self.pull_record
        if "/compare/" in path:
            return {"status": self.compare_status}
        if path.endswith("actions/workflows/dns-deploy.yml"):
            return {"id": DEPLOY_WORKFLOW}
        if path.endswith("actions/workflows/dns-preview.yml"):
            return {"id": PREVIEW_WORKFLOW}
        if path.endswith("git/ref/heads/main"):
            return {"object": {"sha": self.main_sha}}
        if path.endswith("actions/runs/{}".format(DEPLOY_RUN)):
            return self.deploy_run
        if path.endswith("actions/runs/{}".format(PREVIEW_RUN)):
            return self.preview_run
        if path.endswith("/repos/" + REPOSITORY):
            return {"id": REPOSITORY_ID}
        if "actions/workflows/dns-preview.yml/runs?" in path:
            self.assertIn("actor={}&status=success&created=%3E%3D".format(OWNER), path)
            return {"workflow_runs": self.preview_runs}
        if "/artifacts?name=dns-preview-" in path:
            run_id, wanted = int(path.split("/runs/")[1].split("/")[0]), path.split("name=")[1].split("&")[0]
            return {"artifacts": [item for item in self.preview_artifacts
                                  if item["name"] == wanted and item["listed_under"] == run_id]}
        if path.endswith("actions/artifacts/33"):
            return self.plan_artifact
        raise AssertionError(path)

    @contextlib.contextmanager
    def runner(self, env):
        unsealed = self.private / "source"
        with contextlib.ExitStack() as stack:
            for item in (patch.object(pipeline, "ROOT", self.root), patch.object(pipeline, "PRIVATE", self.private),
                         patch.object(pipeline, "SOURCE_DIR", unsealed),
                         patch.object(pipeline, "SOURCE", unsealed / "zones" / "records.tf.json"),
                         patch.object(pipeline, "SCOPE", unsealed / "account-scope.json"),
                         patch.object(pipeline, "OWNERSHIP", unsealed / "ownership.json"),
                         patch("scripts.sealed_source.decrypt_file", side_effect=fake_decrypt),
                         patch.object(pipeline, "r2_client", return_value=(self.client, BUCKET)),
                         patch.object(pipeline, "collect_inventory", return_value=self.snapshot),
                         patch.object(pipeline, "check_backend"),
                         patch.object(pipeline, "private_run", side_effect=self.tofu),
                         patch.object(pipeline, "encrypt_file", side_effect=fake_encrypt),
                         patch.object(pipeline, "decrypt_file", side_effect=fake_decrypt),
                         patch.object(pipeline, "get_json", side_effect=self.api),
                         patch.object(pipeline, "download_archive", side_effect=lambda artifact_id, _token: self.archives[int(artifact_id)]),
                         patch.dict(os.environ, env, clear=True)):
                stack.enter_context(item)
            yield

    def outputs(self):
        return dict(line.split("=", 1) for line in self.github_output.read_text().splitlines())

    def preview(self):
        pr_bundle = self.outside / "pr-dns-source.json.age"
        pr_bundle.write_bytes(self.sealed)
        self.github_output.write_text("")
        with self.runner(self.env("pull_request_target", PREVIEW_RUN, BASE_SHA, PR_NUMBER=str(PR_NUMBER),
                                  PR_HEAD_SHA=PR_HEAD_SHA, PR_BASE_SHA=BASE_SHA)):
            pipeline.run_plan("preview", "pull_request_target", pr_bundle)
        data, digest = archive_of(self.private)
        self.archives[44] = data
        name = "dns-preview-" + self.outputs()["bundle_sha256"]
        # A fork's pull-request workflow can upload any number of artifacts under the same public name.
        # They hang off runs the owner did not trigger, which are never asked for their artifacts.
        forged = [{"id": 900 + index, "name": name, "expired": False, "digest": digest, "listed_under": 700 + index,
                   "workflow_run": {"id": 700 + index}} for index in range(600)]
        self.preview_artifacts = forged + [{"id": 44, "name": name, "expired": False, "listed_under": PREVIEW_RUN,
                                            "workflow_run": {"id": PREVIEW_RUN}, "digest": digest}]
        self.preview_runs = [self.preview_run]

    def deploy_plan(self):
        self.github_output.write_text("")
        with self.runner(self.env("push", DEPLOY_RUN, MERGE_SHA)):
            pipeline.run_plan("normal", "push")
        data, digest = archive_of(self.private)
        self.archives[33] = data
        self.plan_artifact = {"id": 33, "name": "dns-plan-{}".format(DEPLOY_RUN), "expired": False,
                              "workflow_run": {"id": DEPLOY_RUN}, "digest": digest}
        return self.outputs()

    def deploy_apply(self, outputs, **extra):
        env = self.env("push", DEPLOY_RUN, MERGE_SHA, **{
            "PLAN_ARTIFACT_ID": "33", "PLAN_SHA256": outputs["plan_sha256"],
            "DNS_APPLY_CLOUDFLARE_WRITE_TOKEN": "write-token", **extra})
        with self.runner(env):
            pipeline.run_deploy_apply()

    def test_previewed_change_is_planned_and_applied_once_by_the_merge(self):
        self.preview()
        self.assertEqual(self.commands, ["init", "plan", "show"])
        self.assertEqual(self.plan_flags, ["-lock=false"])
        preview_outputs = self.outputs()
        self.assertEqual(preview_outputs["changes"], "true")
        self.assertEqual(preview_outputs["bundle_sha256"], hashlib.sha256(self.sealed).hexdigest())
        summary = self.summary.read_text()
        self.assertIn("Preview: 1 to create, 0 to update, 0 to delete, 1 unchanged.", summary)
        self.assertNotIn("example.test", summary)
        self.assertNotIn(ZONE, summary)
        manifest = json.loads((self.private / "manifest.json").read_text())
        self.assertEqual((manifest["mode"], manifest["event"], manifest["workflow_path"]),
                         ("preview", "pull_request_target", ".github/workflows/dns-preview.yml"))
        self.assertEqual(manifest["pull_request"], {"number": PR_NUMBER, "head_sha": PR_HEAD_SHA})

        self.commands.clear()
        outputs = self.deploy_plan()
        self.assertEqual(self.plan_flags, ["-lock-timeout=5m"])
        self.assertEqual(outputs["changes"], "true")
        manifest = json.loads((self.private / "manifest.json").read_text())
        self.assertEqual((manifest["mode"], manifest["event"], manifest["workflow_path"]),
                         ("normal", "push", ".github/workflows/dns-deploy.yml"))
        self.assertIsNone(manifest["pull_request"])
        self.deploy_apply(outputs)
        self.assertEqual(self.commands, ["init", "plan", "show", "init", "show", "apply"])
        self.assertEqual(json.loads(self.client.raw)["serial"], 2)

    def test_push_that_changes_nothing_needs_no_preview_and_reports_no_changes(self):
        self.plan_json = plan(change(ADDRESS_NEW, ["no-op"]), change(ADDRESS_OLD, ["no-op"]))
        self.state["resources"].append({"mode": "managed", "type": "cloudflare_dns_record", "name": "new",
                                        "instances": [{"attributes": {"id": "new-id", "zone_id": ZONE}}]})
        self.client.raw = json.dumps(self.state).encode()
        self.snapshot["zones"][0]["records"].append({"id": "new-id", "type": "A", "name": "new.example.test",
                                                     "content": "192.0.2.2", "ttl": 300, "meta": {}})
        self.assertEqual(self.deploy_plan()["changes"], "false")
        self.assertNotIn("apply", self.commands)

    def test_change_without_matching_preview_evidence_is_never_handed_to_apply(self):
        def refused(message="No successful preview"):
            self.github_output.write_text("")
            for name in ("dns.tfplan.age", "manifest.json.age"):
                (self.private / name).unlink(missing_ok=True)
            with self.assertRaisesRegex(SafeError, message):
                self.deploy_plan()
            self.assertEqual(self.github_output.read_text(), "")
            self.assertFalse((self.private / "dns.tfplan.age").exists())

        refused()  # no preview at all
        self.preview()
        self.deploy_plan()  # sanity: this evidence is accepted
        cases = {
            "preview run failed": lambda: self.preview_run.update(conclusion="failure"),
            "preview run was a re-run": lambda: self.preview_run.update(run_attempt=2),
            "preview by someone else": lambda: self.preview_run.update(actor={"login": "someone-else"}),
            "preview from another workflow": lambda: self.preview_run.update(workflow_id=DEPLOY_WORKFLOW),
            "preview artifact expired": lambda: self.preview_artifacts[-1].update(expired=True),
            "artifact listed under a run that did not produce it": lambda: self.preview_artifacts[-1]["workflow_run"].update(id=PREVIEW_RUN + 1),
            "no owner preview run in the window": lambda: self.preview_runs.clear(),
            "pull request closed without merging": lambda: self.pull_record.update(merged=False),
            "pull request gained commits after the preview": lambda: self.pull_record["head"].update(sha="f" * 40),
            "pull request came from a fork": lambda: self.pull_record["head"].update(repo={"id": 4242}),
            "pull request's source repository is gone": lambda: self.pull_record["head"].update(repo=None),
            "pull request opened by someone else": lambda: self.pull_record.update(user={"login": "someone-else"}),
            "pull request merged elsewhere": lambda: self.pull_record.update(base={"ref": "release", "repo": {"id": REPOSITORY_ID}}),
            "merge is not part of this commit": lambda: (self.pull_record.update(merge_commit_sha="a" * 40),
                                                         setattr(self, "compare_status", "diverged")),
            "same target from a different live value": lambda: setattr(self, "plan_json", plan(
                dict(change(ADDRESS_NEW, ["create"]), change={"actions": ["create"], "before": {"content": "moved"}}),
                change(ADDRESS_OLD, ["no-op"]))),
            "preview archive replaced": lambda: self.archives.update({44: self.archives[33]}),
            "pipeline changed since the preview": lambda: (self.root / ".github" / "workflows" / "dns-deploy.yml").write_text("name: changed\n"),
            "plan now makes different changes": lambda: setattr(self, "plan_json", plan(
                change(ADDRESS_NEW, ["create"]), change(ADDRESS_OLD, ["update"]))),
            "source changed since the preview": lambda: self.reseal(),
        }
        for label, break_it in cases.items():
            saved = (dict(self.preview_run), json.loads(json.dumps(self.preview_artifacts)), dict(self.archives),
                     self.plan_json, self.sealed)
            saved_pull, self.compare_status = json.loads(json.dumps(self.pull_record)), "identical"
            break_it()
            git_stage_all(self.root)
            with self.subTest(label):
                refused()
            self.preview_run, self.preview_artifacts, self.archives, self.plan_json, self.sealed = saved
            self.pull_record, self.compare_status, self.preview_runs = saved_pull, "identical", [self.preview_run]
            (self.root / ".github" / "workflows" / "dns-deploy.yml").write_text("name: synthetic\n")
            (self.root / "live" / "dns-source.json.age").write_bytes(self.sealed)
            git_stage_all(self.root)
        self.deploy_plan()  # restored evidence is accepted again

    def test_unreadable_or_unrelated_preview_runs_do_not_hide_the_valid_one(self):
        self.preview()
        unrelated = dict(self.preview_run, id=PREVIEW_RUN + 1)   # an owner pull request that needed no preview
        broken = dict(self.preview_run, id=PREVIEW_RUN + 2)      # its artifact listing cannot be read
        odd = dict(self.preview_run, id=PREVIEW_RUN + 3)         # its artifact listing is not a list
        self.preview_runs = [{"malformed": True}, broken, odd, unrelated, self.preview_run]
        real_api = self.api

        def flaky(path, token):
            if "/runs/{}/artifacts?".format(PREVIEW_RUN + 2) in path:
                raise ArtifactError("GitHub API metadata request failed; response details were suppressed.")
            if "/runs/{}/artifacts?".format(PREVIEW_RUN + 3) in path:
                return {"artifacts": "unexpected"}
            return real_api(path, token)

        with patch.object(self, "api", side_effect=flaky):
            self.assertEqual(self.deploy_plan()["changes"], "true")

    def test_refusal_names_the_check_that_rejected_each_preview(self):
        with self.assertRaisesRegex(SafeError, "No preview of this exact bundle was found"):
            self.deploy_plan()
        self.preview()
        real_api = self.api

        def forbidden(path, token):
            if path.endswith("pulls/{}".format(PR_NUMBER)):
                raise ArtifactError("GitHub API metadata request failed with HTTP 403; response details were suppressed.")
            return real_api(path, token)

        with patch.object(self, "api", side_effect=forbidden):
            with self.assertRaisesRegex(SafeError, r"1 candidate\(s\) rejected, 0 artifact lookup\(s\) failed: "
                                                   r"merge check: .*HTTP 403"):
                self.deploy_plan()

        def unlisted(path, token):
            if "/artifacts?name=dns-preview-" in path:
                raise ArtifactError("GitHub API metadata request failed with HTTP 403; response details were suppressed.")
            return real_api(path, token)

        with patch.object(self, "api", side_effect=unlisted):
            with self.assertRaisesRegex(SafeError, r"0 candidate\(s\) rejected, 1 artifact lookup\(s\) failed: "
                                                   r"artifact lookup: .*HTTP 403"):
                self.deploy_plan()
        self.pull_record.update(merged=False)
        with self.assertRaisesRegex(SafeError, "merge check: The previewed pull request was not merged"):
            self.deploy_plan()
        self.pull_record.update(merged=True, head=None)
        with self.assertRaisesRegex(SafeError, "merge check: malformed data"):
            self.deploy_plan()

    def test_merge_followed_by_later_commits_still_counts_when_main_contains_it(self):
        self.preview()
        self.pull_record["merge_commit_sha"] = "a" * 40
        self.compare_status = "ahead"
        self.assertEqual(self.deploy_plan()["changes"], "true")

    def resumed(self, run_id):
        return patch.object(self, "env", side_effect=lambda *a, **k: {
            **DeployOnMergeTests.env(self, *a, **k), "DNS_DEPLOY_RESUME_AFTER": str(run_id)})

    def test_apply_that_started_and_did_not_finish_stops_later_deploys_until_the_owner_resumes(self):
        self.preview()
        planned = {"name": pipeline.PLAN_STEP, "conclusion": "success"}
        plan_job = {"name": "plan", "conclusion": "success", "steps": [planned]}
        apply_step = {"name": pipeline.APPLY_STEP, "conclusion": "failure"}
        marker = {"name": pipeline.MARKER_STEP, "conclusion": "failure"}
        apply_job = {"name": "apply", "conclusion": "failure", "steps": [apply_step, marker]}
        self.history = [{"id": DEPLOY_RUN, "status": "in_progress", "conclusion": None},
                        {"id": 99000, "status": "completed", "conclusion": "skipped", "run_attempt": 1},  # flag off; no jobs call
                        {"id": 98, "status": "completed", "conclusion": "failure"},     # plan refused
                        {"id": 97, "status": "completed", "conclusion": "failure"},     # apply cut short
                        {"id": 96, "status": "completed", "conclusion": "success"}]
        self.jobs = {98: [{"name": "plan", "conclusion": "failure", "steps": [dict(planned, conclusion="failure")]},
                          {"name": "apply", "conclusion": "skipped", "steps": []}],
                     97: [plan_job, apply_job], 96: [plan_job]}

        def stopped(message="Deploy run 97 started applying"):
            self.commands.clear()
            with self.assertRaisesRegex(SafeError, message):
                self.deploy_plan()
            self.assertEqual(self.commands, [])

        stopped()
        for job_result, marked in (("cancelled", "cancelled"), ("timed_out", None), (None, None), ("failure", "skipped")):
            apply_job["conclusion"], marker["conclusion"] = job_result, marked
            with self.subTest(job_result=job_result, marked=marked):
                stopped()
        with self.subTest("no steps reported for a failed apply job"):
            apply_job["steps"] = []
            stopped()
            del apply_job["steps"]
            stopped()
            apply_job["steps"] = [apply_step, marker]
        with self.subTest("a re-run that was refused does not hide the first attempt"):
            refused = {"name": "apply", "conclusion": "failure", "steps": [
                apply_step, dict(marker, conclusion="success")]}
            self.jobs[97] = [plan_job, apply_job, refused]
            stopped()
            self.jobs[97] = [plan_job, apply_job]
        with self.resumed(96):
            stopped()
        with self.resumed(97):
            self.assertEqual(self.deploy_plan()["changes"], "true")
        with self.subTest("re-running the failed run with deploys frozen does not hide it"):
            self.history[2].update(conclusion="skipped", run_attempt=2)
            self.jobs[97] = [plan_job, apply_job, {"name": "guard", "conclusion": "skipped", "steps": []}]
            stopped()
            self.history[2].update(conclusion="failure", run_attempt=1)
            self.jobs[97] = [plan_job, apply_job]
        with self.subTest("a run with more than a hundred job records is read in full"):
            padding = [{"name": "guard", "conclusion": "skipped", "steps": []} for _ in range(150)]
            self.jobs[97] = padding + [plan_job, apply_job]
            stopped()
            self.jobs[97] = [plan_job, apply_job]
        with self.subTest("the owner's resume applies even when that run's jobs cannot be read"):
            self.jobs[97] = {"jobs": None}
            with self.resumed(97):
                self.assertEqual(self.deploy_plan()["changes"], "true")
            self.jobs[97] = [plan_job, apply_job]

        apply_job["conclusion"], marker["conclusion"] = "failure", "success"
        with self.subTest("the step failed before OpenTofu started applying"):
            self.assertEqual(self.deploy_plan()["changes"], "true")
        apply_job["conclusion"], marker["conclusion"] = "failure", "failure"
        with self.subTest("a later deploy that really planned settles it"):
            self.history.insert(1, {"id": 100, "status": "completed", "conclusion": "success"})
            self.jobs[100] = [plan_job]
            self.assertEqual(self.deploy_plan()["changes"], "true")
        with self.subTest("a later successful run in which nothing planned settles nothing"):
            self.jobs[100] = [{"name": "guard", "conclusion": "skipped", "steps": []}]
            stopped()
            del self.history[1]
        with self.subTest("unreadable history is never clean"):
            one = {"id": 1, "name": "apply", "conclusion": "failure", "steps": []}
            for broken in ({"jobs": None}, [], {"total_count": 3, "jobs": [dict(plan_job, id=1)]},
                           {"total_count": True, "jobs": [one]}, {"total_count": False, "jobs": []},
                           {"total_count": 2, "jobs": [one, one]},
                           {"total_count": 1, "jobs": [dict(one, id=[1])]}, {"total_count": 1, "jobs": [dict(one, id=True)]},
                           {"total_count": 1, "jobs": [{"name": "apply", "conclusion": "failure", "steps": []}]},
                           {"total_count": 1, "jobs": [{"id": 1, "name": "apply", "steps": []}]},
                           {"total_count": 1, "jobs": [dict(one, steps="x")]},
                           {"total_count": 1, "jobs": [dict(one, steps=[{"conclusion": "success"}])]}):
                self.jobs[97] = broken if isinstance(broken, dict) else {"jobs": broken}
                with self.subTest(broken=str(broken)[:40]):
                    stopped("history could not be read")
            self.jobs[97] = [plan_job, apply_job]
            self.history = "unreadable"
            stopped("history could not be read")
        with self.subTest("a thousand runs with no clean deploy need an explicit go-ahead"):
            self.history = [{"id": 1000 + index, "status": "completed", "conclusion": "failure"} for index in range(100)]
            self.jobs = {1000 + index: [] for index in range(100)}
            stopped("last 1000 deploy runs")
            with self.resumed("history"):
                self.assertEqual(self.deploy_plan()["changes"], "true")
        with self.subTest("the first deploy ever has no history"):
            self.history = []
            self.assertEqual(self.deploy_plan()["changes"], "true")

    def test_apply_leaves_a_marker_exactly_when_opentofu_starts_applying(self):
        self.preview()
        outputs = self.deploy_plan()
        marker = self.outside / pipeline.APPLY_STARTED_MARKER
        with self.assertRaises(SafeError):
            self.deploy_apply(outputs, RUNNER_TEMP=str(self.outside), PLAN_SHA256="0" * 64)
        self.assertFalse(marker.exists())
        self.deploy_apply(outputs, RUNNER_TEMP=str(self.outside))
        self.assertTrue(marker.exists())
        self.assertEqual(self.commands[-1], "apply")

    def reseal(self):
        self.sealed = self.sealed + b" "  # same plaintext once stripped by the fake cipher's slice, new ciphertext
        (self.root / "live" / "dns-source.json.age").write_bytes(self.sealed)

    def test_apply_refuses_anything_but_this_runs_own_first_attempt_plan(self):
        self.preview()
        outputs = self.deploy_plan()
        good_artifact, good_run = dict(self.plan_artifact), dict(self.deploy_run)

        def attempt(expected, **extra):
            with self.assertRaises(expected):
                self.deploy_apply(outputs, **extra)
            self.assertNotIn("apply", self.commands)

        with self.subTest("second attempt"):
            attempt(ArtifactError, GITHUB_RUN_ATTEMPT="2")
        with self.subTest("not the owner"):
            attempt(ArtifactError, GITHUB_ACTOR="someone-else")
        with self.subTest("dispatch instead of push"):
            attempt(ArtifactError, GITHUB_EVENT_NAME="workflow_dispatch")
        with self.subTest("digest handed over does not match"):
            attempt(SafeError, PLAN_SHA256="0" * 64)
        with self.subTest("missing hand-over"):
            attempt(SafeError, PLAN_ARTIFACT_ID="")
        with self.subTest("main advanced"):
            self.main_sha = "d" * 40
            attempt(SafeError)
            self.main_sha = MERGE_SHA
        with self.subTest("artifact from another run"):
            self.plan_artifact["workflow_run"] = {"id": DEPLOY_RUN - 1}
            attempt(ArtifactError)
            self.plan_artifact = dict(good_artifact)
        with self.subTest("a preview artifact offered as the plan"):
            self.plan_artifact = dict(self.preview_artifacts[-1], id=33)
            attempt(ArtifactError)
            self.plan_artifact = dict(good_artifact)
        with self.subTest("preview payload under the plan's name"):
            self.archives[33], digest = self.archives[44], self.preview_artifacts[-1]["digest"]
            self.plan_artifact["digest"] = digest
            attempt((ArtifactError, SafeError))
            self.plan_artifact = dict(good_artifact)
        with self.subTest("run metadata is not a push run"):
            self.deploy_run["event"] = "workflow_dispatch"
            attempt(SafeError)
            self.deploy_run = dict(good_run)
        with self.subTest("state changed after the plan"):
            original = self.client.raw
            self.client.raw = json.dumps({**self.state, "serial": 7}).encode()
            attempt(ArtifactError)
            self.client.raw = original

    def test_preview_and_push_modes_are_bound_to_their_own_triggers(self):
        for mode, event in (("preview", "push"), ("normal", "pull_request_target"), ("import-only", "push")):
            with self.subTest(mode=mode, event=event), self.runner(self.env(event, DEPLOY_RUN, MERGE_SHA)):
                with self.assertRaisesRegex(SafeError, "does not match its trigger"):
                    pipeline.run_plan(mode, event, self.root / "live" / "dns-source.json.age")
        self.assertEqual(self.commands, [])


class DigestTests(unittest.TestCase):
    def test_changes_digest_ignores_order_and_detects_any_different_action_or_value(self):
        first = dict(change(ADDRESS_NEW, ["create"]))
        first["change"]["after"] = {"content": "192.0.2.2"}
        second = change(ADDRESS_OLD, ["no-op"])
        base = pipeline.changes_digest(plan(first, second))
        self.assertEqual(base, pipeline.changes_digest(plan(second, first)))
        other_value = json.loads(json.dumps(first))
        other_value["change"]["after"]["content"] = "192.0.2.3"
        other_before = json.loads(json.dumps(first))
        other_before["change"]["before"] = {"content": "192.0.2.9"}
        unknown = json.loads(json.dumps(first))
        unknown["change"]["after_unknown"] = {"content": True}
        for different in (plan(first), plan(first, change(ADDRESS_OLD, ["update"])), plan(other_value, second),
                          plan(other_before, second), plan(unknown, second)):
            self.assertNotEqual(base, pipeline.changes_digest(different))
        with self.assertRaises(SafeError):
            pipeline.changes_digest({"resource_changes": [{"address": "x"}]})

    def test_summary_counts_actions_only(self):
        counts = pipeline.summarize(plan(change("a", ["create"]), change("b", ["update"]), change("c", ["delete"]),
                                         change("d", ["no-op"]), change("e", ["no-op"])))
        self.assertEqual(counts, {"create": 1, "update": 1, "delete": 1, "unchanged": 2})
        for odd in (["read"], ["delete", "create"], [], None, [{}], [["create"]]):
            with self.subTest(odd=odd), self.assertRaises(SafeError):
                pipeline.summarize(plan(change("a", odd)))

    def test_pipeline_digest_covers_scripts_workflows_and_the_opentofu_root_but_not_documents(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "scripts").mkdir()
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / "docs").mkdir()
            (root / "scripts" / "nested").mkdir()
            (root / ".github" / "actions" / "local").mkdir(parents=True)
            files = {"scripts/a.py": "a", "scripts/nested/b.py": "b", ".github/workflows/w.yml": "w",
                     ".github/workflows/other.yaml": "o", ".github/actions/local/action.yml": "c",
                     "versions.tf": "v", "backend.tf": "b", ".terraform.lock.hcl": "l", ".gitattributes": "g",
                     "docs/x.md": "x", "README.md": "r"}
            for name, text in files.items():
                (root / name).write_text(text)
            (root / "scripts" / "__pycache__").mkdir()
            (root / "scripts" / "__pycache__" / "a.pyc").write_text("cache")
            base = pipeline.pipeline_sha256(root)
            for name in files:
                (root / name).write_text(files[name] + "changed")
                with self.subTest(name=name):
                    (self.assertEqual if name in ("docs/x.md", "README.md") else self.assertNotEqual)(
                        base, pipeline.pipeline_sha256(root))
                (root / name).write_text(files[name])
            (root / "scripts" / "new.py").write_text("n")
            self.assertNotEqual(base, pipeline.pipeline_sha256(root))


_identity = patch.dict("os.environ", IDENTITY)


def setUpModule():
    _identity.start()


def tearDownModule():
    _identity.stop()


class GitHubApiErrorTests(unittest.TestCase):
    def test_api_failures_report_the_http_status_and_nothing_else(self):
        import urllib.error
        from scripts import github_api

        def refuse(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, io.BytesIO(b"secret body"))

        with self.assertRaises(ArtifactError) as raised:
            github_api.get_json("/repos/owner/repo/pulls/7", "token", opener=refuse)
        message = str(raised.exception)
        self.assertIn("HTTP 403", message)
        for leaked in ("secret body", "Forbidden", "/pulls/7", "token"):
            self.assertNotIn(leaked, message)


if __name__ == "__main__":
    unittest.main()
