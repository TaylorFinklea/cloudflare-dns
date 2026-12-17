import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def text(name):
    return (WORKFLOWS / name).read_text(encoding="utf-8")


class WorkflowWiringTests(unittest.TestCase):
    def test_account_and_state_identifiers_come_from_secrets_never_variables(self):
        for path in WORKFLOWS.glob("*.yml"):
            with self.subTest(workflow=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), r"vars\.R2_")
        for name in ("dns-plan.yml", "dns-apply.yml", "dns-deploy.yml", "dns-preview.yml"):
            for secret in ("R2_ACCOUNT_ID", "R2_STATE_BUCKET", "R2_STATE_KEY", "DNS_AGE_IDENTITY"):
                self.assertIn("{0}: ${{{{ secrets.{0} }}}}".format(secret), text(name))

    def test_age_identity_is_scoped_to_the_single_step_that_runs_the_pipeline(self):
        for name, expected in (("dns-plan.yml", 1), ("dns-apply.yml", 1), ("dns-deploy.yml", 2), ("dns-preview.yml", 1)):
            lines = text(name).splitlines()
            at = [index for index, line in enumerate(lines) if "DNS_AGE_IDENTITY" in line]
            self.assertEqual(len(at), expected, name)
            for position in at:
                self.assertEqual(lines[position], "          DNS_AGE_IDENTITY: ${{ secrets.DNS_AGE_IDENTITY }}")
                step = max(index for index, line in enumerate(lines[:position]) if line.startswith("      - "))
                block = "\n".join(lines[step:position + 12])
                self.assertIn("        env:", block)
                self.assertRegex(block, r"run: python3 -m scripts\.pipeline (plan|apply|deploy-plan|deploy-apply|preview)")

    def test_pull_request_workflow_runs_only_main_code_and_takes_event_data_through_env(self):
        preview = text("dns-preview.yml")
        self.assertIn("  pull_request_target:", preview)
        self.assertNotRegex(preview, r"(?m)^\s+ref:")  # every checkout is the default: main, never the pull request
        self.assertNotIn("github.head_ref", preview)
        for workflow in WORKFLOWS.glob("*.yml"):
            for line in workflow.read_text(encoding="utf-8").splitlines():
                if "github.event." in line and "group:" not in line:
                    with self.subTest(workflow=workflow.name, line=line.strip()):
                        self.assertRegex(line, r"^\s+[A-Z_]+: \$\{\{ github\.event\.[a-z_.]+ \}\}$")
        gate = preview[preview.index("  gate:"):preview.index("  preview:")]
        self.assertNotIn("secrets.", gate)
        self.assertNotIn("environment:", gate)
        job = preview[preview.index("  preview:"):preview.index("  result:")]
        self.assertIn("environment: dns-preview", job)
        self.assertLess(job.index("scripts.pr_source extract"), job.index("scripts.pipeline preview"))
        self.assertNotRegex(job, r"DNS_(PLAN|APPLY)_")  # previews never hold plan or apply credentials

    def test_only_the_deploy_plan_job_can_read_pull_requests(self):
        # `require_merged` reads the previewed pull request, so only the plan job is given this scope.
        deploy = text("dns-deploy.yml")
        jobs = deploy.index("\njobs:\n")
        plan_start, apply_start = deploy.index("\n  plan:\n"), deploy.index("\n  apply:\n")
        plan_job = deploy[plan_start:apply_start]
        self.assertIn("\n    permissions:\n      contents: read\n      actions: read\n      pull-requests: read\n", plan_job)
        for outside in (deploy[:jobs], deploy[jobs:plan_start], deploy[apply_start:]):
            self.assertNotIn("pull-requests", outside)

    def test_deploy_applies_unless_the_plan_explicitly_reported_no_changes(self):
        deploy = text("dns-deploy.yml")
        self.assertIn("if: needs.plan.outputs.changes != 'false'", deploy)
        self.assertIn("if: vars.DNS_DEPLOY_ENABLED == 'true'", deploy)
        self.assertIn("event='push'", deploy)
        self.assertNotIn("paths:", deploy)
        apply_job = deploy[deploy.index("\n  apply:"):]
        self.assertIn("environment: dns-apply", apply_job)
        self.assertNotIn("DNS_APPLY_CLOUDFLARE_WRITE_TOKEN", deploy[:deploy.index("\n  apply:")])

    def test_uncertain_apply_detection_names_the_real_apply_step(self):
        from scripts.pipeline import APPLY_STARTED_MARKER, APPLY_STEP, MARKER_STEP, PLAN_STEP
        deploy = text("dns-deploy.yml")
        for name in (PLAN_STEP, APPLY_STEP, MARKER_STEP):
            self.assertEqual(deploy.count("      - name: " + name + "\n"), 1, name)
        self.assertIn("run: python3 -m scripts.pipeline deploy-plan", deploy[deploy.index(PLAN_STEP):deploy.index(APPLY_STEP)])
        self.assertIn("run: python3 -m scripts.pipeline deploy-apply", deploy[deploy.index(APPLY_STEP):deploy.index(MARKER_STEP)])
        marker = deploy[deploy.index(MARKER_STEP):]
        self.assertIn("        if: always()", marker)
        self.assertIn('"$RUNNER_TEMP/{}"'.format(APPLY_STARTED_MARKER), marker)
        start = "        run: |\n"
        script = "\n".join(line[10:] for line in marker[marker.index(start) + len(start):].splitlines())
        with tempfile.TemporaryDirectory() as temp:
            def code(outcome):
                return subprocess.run(["bash", "-c", script], capture_output=True, env={
                    "PATH": os.environ["PATH"], "RUNNER_TEMP": temp, "OUTCOME": outcome}).returncode
            self.assertEqual([code(outcome) for outcome in ("success", "failure", "cancelled", "skipped")], [0, 0, 0, 0])
            Path(temp, APPLY_STARTED_MARKER).write_text("started\n")
            self.assertEqual([code(outcome) for outcome in ("success", "failure", "cancelled", "")], [0, 1, 1, 1])
        self.assertIn("DNS_DEPLOY_RESUME_AFTER: ${{ vars.DNS_DEPLOY_RESUME_AFTER }}", deploy)

    def test_result_job_passes_only_for_a_clean_gate_and_a_needed_preview_that_succeeded(self):
        preview = text("dns-preview.yml")
        job = preview[preview.index("\n  result:"):]
        self.assertIn("    if: always()", job)
        self.assertIn("    needs: [gate, preview]", job)
        marker = "        run: |\n"
        script = "\n".join(line[10:] for line in job[job.index(marker) + len(marker):].splitlines())
        outcomes = {}
        for gate in ("success", "failure", "cancelled", "skipped"):
            for needed in ("true", "false", ""):
                for result in ("success", "failure", "cancelled", "skipped"):
                    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                          env={"PATH": os.environ["PATH"], "GATE": gate, "NEEDED": needed, "PREVIEW": result})
                    outcomes[(gate, needed, result)] = done.returncode
        passing = {key for key, code in outcomes.items() if code == 0}
        self.assertEqual(passing, {("success", "false", "skipped"), ("success", "true", "success")})
        self.assertEqual(len(outcomes), 48)

    def test_preview_artifact_retention_matches_the_evidence_search_window(self):
        from scripts.pipeline import PREVIEW_RETENTION_DAYS
        self.assertIn("          retention-days: {}\n".format(PREVIEW_RETENTION_DAYS), text("dns-preview.yml"))

    def test_public_run_names_are_fixed_and_never_take_a_commit_or_pull_request_title(self):
        for name in ("dns-deploy.yml", "dns-preview.yml"):
            self.assertRegex(text(name), r"(?m)^run-name: DNS [a-z ]+$")

    def test_privileged_guards_require_the_sealed_bundle_and_no_plaintext_source(self):
        for name in ("dns-plan.yml", "dns-apply.yml", "dns-deploy.yml"):
            self.assertIn("['live/dns-source.json.age']", text(name))
            self.assertNotIn("records.tf.json", text(name))

    def test_pull_request_validation_has_no_secrets_and_uses_the_example_zone(self):
        validate = text("validate.yml")
        self.assertNotIn("secrets.", validate)
        self.assertNotIn("environment:", validate)
        self.assertIn("python3 -m scripts.validate_source example", validate)

    def test_only_encrypted_files_are_uploaded_as_artifacts(self):
        for path in WORKFLOWS.glob("*.yml"):
            body = path.read_text(encoding="utf-8")
            for block in re.findall(r"uses: actions/upload-artifact@.*?(?=\n      - |\Z)", body, re.S):
                listed = block[block.index("path:") + len("path:"):]
                listed = listed[:re.search(r"\n\s+[a-z-]+: ", listed + "\n key: ").start()]
                paths = [item for item in listed.replace("|", " ").split() if item]
                with self.subTest(workflow=path.name):
                    self.assertTrue(paths and all(item.startswith(".private/") and item.endswith(".age") for item in paths), paths)


if __name__ == "__main__":
    unittest.main()
