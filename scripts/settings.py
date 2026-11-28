"""Deployment identity from GitHub Actions variables; every lookup fails closed when unset or malformed.

Nothing deployment-specific is hard-coded: a fork supplies its own owner, repository ID, R2 target, and
age recipient as repository variables. Forks never inherit variables or secrets, so every privileged
guard rejects them until their owner configures them deliberately.
"""

import os
import re


class SettingsError(ValueError):
    pass


OWNER_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
REPOSITORY = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}$")
REPOSITORY_ID = re.compile(r"^[1-9][0-9]{0,19}$")
BUCKET = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
STATE_KEY = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._/-]{0,250}\.tfstate$")
AGE_RECIPIENT = re.compile(r"^age1[0-9a-z]{58}$")


def _value(name, pattern, env):
    value = (os.environ if env is None else env).get(name, "")
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise SettingsError("Deployment setting {} is missing or malformed.".format(name))
    return value


def owner_login(env=None):
    """The only GitHub login allowed to dispatch privileged workflows."""
    return _value("DNS_OWNER_LOGIN", OWNER_LOGIN, env)


def repository_id(env=None):
    """Numeric repository ID pinned by an administrator-set variable."""
    return int(_value("DNS_REPOSITORY_ID", REPOSITORY_ID, env))


def repository(env=None):
    """`owner/name` slug supplied by GitHub Actions for API paths."""
    return _value("GITHUB_REPOSITORY", REPOSITORY, env)


def state_bucket(env=None):
    return _value("R2_STATE_BUCKET", BUCKET, env)


def state_key(env=None):
    key = _value("R2_STATE_KEY", STATE_KEY, env)
    if "//" in key or "/./" in key or ".." in key or key.startswith(("history/", "probe/")):
        raise SettingsError("Deployment setting R2_STATE_KEY overlaps reserved R2 prefixes.")
    return key


def age_recipient(env=None):
    """Public age key that encrypts every uploaded artifact."""
    return _value("DNS_AGE_RECIPIENT", AGE_RECIPIENT, env)
