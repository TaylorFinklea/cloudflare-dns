"""Manual, R2-only probe of native OpenTofu S3 locking and conditional object creation."""

import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from scripts import settings
from scripts.check_backend import BackendError, check_backend
from scripts.plan_artifact import ArtifactError, verify_dispatch


RUN_ID = re.compile(r"^[1-9][0-9]*$")
ACCOUNT_ID = re.compile(r"^[0-9a-f]{32}$")


class ProbeError(Exception):
    pass


def require_context(env):
    verify_dispatch(env)
    if env.get("DNS_BACKEND_PROBE_ENABLED") != "true":
        raise ProbeError("Backend probe is disabled.")
    if env.get("TF_WORKSPACE") != "default":
        raise ProbeError("Only the default OpenTofu workspace is approved.")
    if (not ACCOUNT_ID.fullmatch(env.get("R2_ACCOUNT_ID", ""))
            or not RUN_ID.fullmatch(env.get("GITHUB_RUN_ID", ""))
            or not env.get("AWS_ACCESS_KEY_ID") or not env.get("AWS_SECRET_ACCESS_KEY")):
        raise ProbeError("Approved R2 probe target, run identity, or credentials are missing.")
    try:
        return settings.state_bucket(env)
    except settings.SettingsError:
        raise ProbeError("Approved R2 probe target, run identity, or credentials are missing.")


def error_code(exc):
    response = getattr(exc, "response", None)
    return response.get("Error", {}).get("Code") if isinstance(response, dict) else None


def put_new(client, bucket, key, body):
    try:
        client.put_object(Bucket=bucket, Key=key, Body=body, IfNoneMatch="*")
    except Exception:
        raise ProbeError("Probe object could not be created conditionally.")


def get_owned(client, bucket, key):
    try:
        return client.get_object(Bucket=bucket, Key=key)["Body"].read()
    except Exception:
        raise ProbeError("Probe object ownership could not be verified.")


def require_absent(client, bucket, key):
    try:
        client.head_object(Bucket=bucket, Key=key)
    except Exception as exc:
        if error_code(exc) in ("404", "NoSuchKey", "NotFound"):
            return
        raise ProbeError("Probe object absence could not be verified.")
    raise ProbeError("Probe object unexpectedly exists.")


def delete_owned(client, bucket, key, body):
    if get_owned(client, bucket, key) != body:
        raise ProbeError("Probe object ownership changed; cleanup stopped.")
    try:
        client.delete_object(Bucket=bucket, Key=key)
    except Exception:
        raise ProbeError("Verified probe object could not be removed.")
    require_absent(client, bucket, key)


def run_tofu(arguments, work, log_path):
    with open(log_path, "wb") as log:
        os.fchmod(log.fileno(), 0o600)
        try:
            result = subprocess.run(["tofu", *arguments], cwd=work, stdout=log,
                                    stderr=subprocess.STDOUT, timeout=180, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise ProbeError("OpenTofu probe command failed or timed out; private details were suppressed.")
    return result.returncode


def new_client(account):
    try:
        import boto3
        from botocore.config import Config
        return boto3.client("s3", endpoint_url="https://{}.r2.cloudflarestorage.com".format(account),
                            region_name="auto", config=Config(s3={"addressing_style": "path"}))
    except Exception:
        raise ProbeError("Pinned R2 SDK could not be initialized.")


def exercise_probe(client, bucket, work, state_key, lock_key, test_key, probe_id):
    lock_id = str(uuid.uuid4())
    lock_info = {"ID": lock_id, "Path": bucket + "/" + state_key,
                 "Operation": "OperationTypePlan", "Who": "dns-backend-probe@github-actions",
                 "Version": "1.13.2", "Created": datetime.now(timezone.utc).isoformat(), "Info": ""}
    lock_body = json.dumps(lock_info, sort_keys=True).encode("utf-8")
    put_new(client, bucket, lock_key, lock_body)
    try:
        code = run_tofu(["plan", "-input=false", "-no-color", "-lock-timeout=1s"],
                        work, work / "contended.log")
        text = (work / "contended.log").read_text(encoding="utf-8", errors="replace")
        if code == 0 or "Error acquiring the state lock" not in text or lock_id not in text:
            raise ProbeError("OpenTofu did not prove native lock contention with the owned lock.")
    finally:
        delete_owned(client, bucket, lock_key, lock_body)
    if run_tofu(["plan", "-input=false", "-no-color", "-lock-timeout=5s"],
                work, work / "released.log") != 0:
        raise ProbeError("OpenTofu did not plan after owned lock release.")
    require_absent(client, bucket, lock_key)
    require_absent(client, bucket, state_key)

    test_body = ("probe:" + probe_id).encode("ascii")
    put_new(client, bucket, test_key, test_body)
    try:
        try:
            client.put_object(Bucket=bucket, Key=test_key, Body=test_body, IfNoneMatch="*")
        except Exception as exc:
            if error_code(exc) not in ("412", "PreconditionFailed"):
                raise ProbeError("R2 conditional PUT failure was not HTTP 412.")
        else:
            raise ProbeError("R2 accepted a second conditional PUT for an existing probe object.")
    finally:
        delete_owned(client, bucket, test_key, test_body)
    require_absent(client, bucket, lock_key)
    require_absent(client, bucket, state_key)


def run_probe(env=None, client=None):
    env = os.environ if env is None else env
    bucket = require_context(env)
    client = new_client(env["R2_ACCOUNT_ID"]) if client is None else client
    probe_id = str(uuid.uuid4())
    prefix = "probe/{}-{}/".format(env["GITHUB_RUN_ID"], probe_id)
    if not re.fullmatch(r"probe/[1-9][0-9]*-[0-9a-f-]{36}/", prefix):
        raise ProbeError("Probe key prefix is invalid.")
    state_key = prefix + "state.tfstate"
    lock_key = state_key + ".tflock"
    test_key = prefix + "conditional-put-test"
    endpoint = "https://{}.r2.cloudflarestorage.com".format(env["R2_ACCOUNT_ID"])
    config = {"bucket": bucket, "key": state_key, "region": "auto", "endpoints": {"s3": endpoint},
              "use_lockfile": True, "skip_credentials_validation": True, "skip_region_validation": True,
              "skip_requesting_account_id": True, "skip_metadata_api_check": True, "force_path_style": True}
    with tempfile.TemporaryDirectory(prefix="dns-r2-probe-") as temp:
        work = Path(temp)
        os.chmod(work, 0o700)
        (work / "backend.tf").write_text('terraform {\n  backend "s3" {}\n}\n', encoding="utf-8")
        backend_file = work / "backend-config.json"
        backend_file.write_text(json.dumps(config, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(backend_file, 0o600)
        require_absent(client, bucket, state_key)
        require_absent(client, bucket, lock_key)
        require_absent(client, bucket, test_key)
        if run_tofu(["init", "-input=false", "-no-color", "-backend-config=" + str(backend_file)],
                    work, work / "init.log") != 0:
            raise ProbeError("OpenTofu backend initialization failed; private details were suppressed.")
        backend_env = dict(env, R2_STATE_KEY=state_key)
        check_backend(str(work / ".terraform" / "terraform.tfstate"), backend_env)
        require_absent(client, bucket, state_key)
        require_absent(client, bucket, lock_key)
        exercise_probe(client, bucket, work, state_key, lock_key, test_key, probe_id)
        require_absent(client, bucket, state_key)
        require_absent(client, bucket, lock_key)
    print("R2 backend probe passed: native lock contention, release, and conditional PUT.")


def main():
    try:
        run_probe()
    except (ProbeError, ArtifactError, BackendError, settings.SettingsError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
