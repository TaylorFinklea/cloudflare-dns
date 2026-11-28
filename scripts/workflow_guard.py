"""Credential-free fail-closed guard before any privileged GitHub environment is assigned."""

import json
import os
import urllib.error
import urllib.parse
import urllib.request

from scripts import settings
from scripts.plan_artifact import ArtifactError, verify_trigger


API = "https://api.github.com"


def _get_json(url, token, opener=urllib.request.urlopen):
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token,
                              "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with opener(request, timeout=15) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise ArtifactError("GitHub preflight could not verify protected environment access.")


def check_environment(repo, name, token, opener=urllib.request.urlopen):
    if name not in ("dns-plan", "dns-apply", "dns-preview"):
        raise ArtifactError("Privileged environment name is not approved.")
    root = API + "/repos/{}/environments/{}".format(repo, urllib.parse.quote(name, safe=""))
    env = _get_json(root, token, opener)
    policy = env.get("deployment_branch_policy") if isinstance(env, dict) else None
    if not isinstance(policy, dict) or policy.get("custom_branch_policies") is not True:
        raise ArtifactError("Environment is missing its explicit main-branch allowlist.")
    pages = _get_json(root + "/deployment-branch-policies?per_page=100", token, opener)
    rows = pages.get("branch_policies") if isinstance(pages, dict) else None
    if (not isinstance(rows, list) or pages.get("total_count") != 1 or len(rows) != 1
            or rows[0].get("type") != "branch" or rows[0].get("name") != "main"):
        raise ArtifactError("Environment branch policy is not restricted to main only.")


def check(context, flags, required_files, environments, required_flag="DNS_AUTOMATION_ENABLED",
          environment_checker=check_environment, event="workflow_dispatch"):
    verify_trigger(context, event)
    if flags.get(required_flag) != "true":
        raise ArtifactError("Requested automation is disabled; owner must explicitly enable the reviewed flag.")
    for name in required_files:
        if not os.path.isfile(name):
            raise ArtifactError("Required reviewed DNS source is missing; no privileged environment was entered.")
    try:
        repository = settings.repository(context)
    except settings.SettingsError:
        raise ArtifactError("GitHub repository slug is unavailable.")
    for name in environments:
        environment_checker(repository, name, context.get("GITHUB_TOKEN", ""))
