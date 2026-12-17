"""Minimal authenticated GitHub Actions metadata and artifact reads; never logs response bodies or URLs."""

import json
import urllib.error
import urllib.parse
import urllib.request

from scripts import settings
from scripts.plan_artifact import ArtifactError, verify_artifact_metadata, verify_run


API = "https://api.github.com"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get_json(path, token, opener=urllib.request.urlopen):
    request = urllib.request.Request(API + path, headers={"Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with opener(request, timeout=30) as response:
            data = response.read()
        return json.loads(data.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # The status is diagnostic evidence (say 403 or 404 against an outage) and reveals nothing else.
        raise ArtifactError("GitHub API metadata request failed with HTTP {}; response details were suppressed."
                            .format(int(exc.code)))
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise ArtifactError("GitHub API metadata request failed; response details were suppressed.")


def download_archive(artifact_id, token, opener=None):
    request = urllib.request.Request(API + "/repos/{}/actions/artifacts/{}/zip".format(settings.repository(), artifact_id),
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"})
    redirect_opener = opener or urllib.request.build_opener(NoRedirect())
    try:
        response = redirect_opener.open(request, timeout=30)
        with response:
            return response.read()
    except urllib.error.HTTPError as exc:
        if exc.code != 302:
            raise ArtifactError("GitHub artifact download failed; response details were suppressed.")
        location = exc.headers.get("Location")
        parsed = urllib.parse.urlsplit(location or "")
        if parsed.scheme != "https" or not parsed.netloc:
            raise ArtifactError("GitHub artifact download redirect is invalid.")
        try:
            # Signed storage URL is intentionally fetched without the GitHub bearer token.
            with urllib.request.urlopen(location, timeout=60) as response:
                return response.read()
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
            raise ArtifactError("Signed artifact download failed; response details were suppressed.")
    except (urllib.error.URLError, TimeoutError, OSError):
        raise ArtifactError("GitHub artifact download failed; response details were suppressed.")


def fetch_approved_plan(run_id, artifact_id, expected_name, workflow_id, expected_sha, token):
    run = get_json("/repos/{}/actions/runs/{}".format(settings.repository(), run_id), token)
    repo = get_json("/repos/{}".format(settings.repository()), token)
    if not isinstance(repo, dict) or repo.get("id") != settings.repository_id():
        raise ArtifactError("GitHub repository identity is not verified.")
    verify_run(run, run_id, expected_sha, workflow_id)
    artifact = get_json("/repos/{}/actions/artifacts/{}".format(settings.repository(), artifact_id), token)
    verify_artifact_metadata(artifact, artifact_id, run_id, expected_name)
    archive = download_archive(artifact_id, token)
    return archive, artifact.get("digest"), run


def verify_not_previously_applied(plan_run_id, artifact_id, plan_sha, mode, current_run_id, apply_workflow_id, token, created_at):
    marker = "dns-apply|plan_run={}|artifact_id={}|plan_sha={}|mode={}".format(plan_run_id, artifact_id, plan_sha, mode)
    page = 1
    seen_ids = set()
    expected_total = None
    while True:
        data = get_json("/repos/{}/actions/workflows/{}/runs?event=workflow_dispatch&branch=main&per_page=100&page={}".format(
            settings.repository(), apply_workflow_id, page), token)
        rows = data.get("workflow_runs") if isinstance(data, dict) else None
        total = data.get("total_count") if isinstance(data, dict) else None
        if (not isinstance(rows, list) or not isinstance(total, int) or isinstance(total, bool)
                or total < 0 or total >= 1000 or (expected_total is not None and total != expected_total)):
            raise ArtifactError("Apply run history is incomplete; replay status cannot be verified.")
        expected_total = total
        if len(rows) != min(100, total - len(seen_ids)):
            raise ArtifactError("Apply run history page is truncated or inconsistent.")
        for run in rows:
            if not isinstance(run, dict) or not isinstance(run.get("id"), int) or run["id"] in seen_ids:
                raise ArtifactError("Apply run history contains invalid metadata.")
            seen_ids.add(run["id"])
            if str(run.get("id")) == str(current_run_id):
                continue
            if run.get("display_title") == marker:
                raise ArtifactError("This saved plan already has a prior apply attempt; reconcile and create a new plan.")
        if len(seen_ids) == total:
            break
        page += 1
        if page > 10:
            raise ArtifactError("Apply run history exceeded the safety limit.")
