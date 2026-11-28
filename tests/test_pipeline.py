import contextlib
import copy
import hashlib
import io
import json
import os
import sys
import zipfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.cloudflare_dns import SafeError
from scripts.github_api import verify_not_previously_applied
from scripts.pipeline import enforce_plan_policy, final_preapply_checks, read_inputs
from scripts.live_inventory import inventory_fingerprint
from scripts.plan_artifact import ArtifactError
from scripts.plan_policy import PolicyError
from scripts import pipeline
from scripts.scope_check import validate_record_ownership

from unittest.mock import patch as _patch

from support import BUCKET, IDENTITY, OWNER, REPOSITORY, REPOSITORY_ID, RETIREMENT_PINS, git_stage_all

_identity = _patch.dict("os.environ", IDENTITY)
_pins = _patch.dict("scripts.config_check.RETIREMENT_SETTINGS", RETIREMENT_PINS)


def setUpModule():
    _identity.start()
    _pins.start()


def tearDownModule():
    _pins.stop()
    _identity.stop()



ACCOUNT = "a" * 32
ZONE = "b" * 32
RETIREMENT_ZONE = "dddddddddddddddddddddddddddddddd"
ADDRESS_OLD = "cloudflare_dns_record.old"
ADDRESS_NEW = "cloudflare_dns_record.new"
PROVIDER = "registry.terraform.io/cloudflare/cloudflare"
AGE_IDENTITY = "AGE-SECRET-KEY-1" + "Q" * 58


def fake_encrypt(source, target, recipient):
    """Reversible stand-in for age so tests never need the binary."""
    assert recipient == IDENTITY["DNS_AGE_RECIPIENT"]
    Path(target).write_bytes(b"age-test:" + Path(source).read_bytes()[::-1])


def fake_decrypt(source, identity, max_bytes):
    data = Path(source).read_bytes()
    assert identity == AGE_IDENTITY and data.startswith(b"age-test:")
    assert "DNS_AGE_IDENTITY" not in os.environ
    return data[len(b"age-test:"):][::-1][:max_bytes]


def fixtures():
    snapshot = {"format_version": 1, "zones": [{"id": ZONE, "name": "example.test",
        "status": "active", "account_id": ACCOUNT, "records": [
            {"id": "old-id", "type": "A", "name": "example.test", "content": "192.0.2.1", "ttl": 300, "meta": {}},
        ]}]}
    scope = {"format_version": 1, "scope_complete": True, "account_id": ACCOUNT,
        "zones": [{"id": ZONE, "name": "example.test", "status": "active", "disposition": "adopt"}]}
    ownership = {"format_version": 1, "inventory_ids": [ZONE + "/old-id"],
        "records": {ZONE + "/old-id": {"disposition": "ordinary_dns", "expected_type": "A", "address": ADDRESS_OLD}},
        "planned_creates": {ADDRESS_NEW: {"zone_id": ZONE, "expected_type": "A"}}}
    source = {"resource": {"cloudflare_dns_record": {
        "old": {"zone_id": ZONE, "name": "example.test", "type": "A", "ttl": 300,
                "content": "192.0.2.1", "lifecycle": {"prevent_destroy": True}},
        "new": {"zone_id": ZONE, "name": "new.example.test", "type": "A", "ttl": 300,
                "content": "192.0.2.2", "lifecycle": {"prevent_destroy": True}},
    }}, "import": [{"id": ZONE + "/old-id", "to": ADDRESS_OLD}]}
    return snapshot, scope, ownership, source


def plan(*changes):
    return {"format_version": "1.2", "terraform_version": "1.13.2", "resource_changes": list(changes)}


def change(address, actions, importing=None):
    result = {"mode": "managed", "type": "cloudflare_dns_record", "provider_name": PROVIDER,
              "address": address, "change": {"actions": actions}}
    if importing is not None:
        result["change"]["importing"] = {"id": importing}
    return result


class FakeR2:
    def __init__(self, raw):
        self.raw = raw

    def get_object(self, **_):
        if self.raw is None:
            class Missing(Exception):
                response = {"Error": {"Code": "NoSuchKey"}}
            raise Missing()
        return {"Body": io.BytesIO(self.raw), "ETag": '"synthetic-etag"'}

    def put_object(self, **kwargs):
        if not kwargs["Key"].startswith("history/") or kwargs.get("IfNoneMatch") != "*":
            raise AssertionError("Unexpected R2 write")
        return {}


class PipelineTests(unittest.TestCase):
    def retirement_fixtures(self):
        ordinary_snapshot, scope, ownership, source = fixtures()
        zone = RETIREMENT_ZONE
        ordinary_snapshot["zones"][0]["id"] = zone
        scope["zones"][0]["id"] = zone
        old_key = ZONE + "/old-id"
        ownership["records"][zone + "/old-id"] = ownership["records"].pop(old_key)
        ownership["inventory_ids"] = [zone + "/old-id"]
        source["resource"]["cloudflare_dns_record"]["old"]["zone_id"] = zone
        source["resource"]["cloudflare_dns_record"]["new"]["zone_id"] = zone
        source["import"][0]["id"] = zone + "/old-id"
        ownership["planned_creates"][ADDRESS_NEW]["zone_id"] = zone
        targets = {}
        state_resources = []
        actual = []
        definitions = [
            ("11111111111111111111111111111111", "dns_11111111111111111111111111111111_17898af2372e",
             "retired.example.test", "CNAME", "retired-site.pages.example", True,
             {"flatten_cname": False}, {"flatten_cname": False, "ipv4_only": False, "ipv6_only": False}),
            ("22222222222222222222222222222222", "dns_22222222222222222222222222222222_96218d097321",
             "api.retired.example.test", "A", "192.0.2.44", False,
             {}, {"flatten_cname": None, "ipv4_only": None, "ipv6_only": None}),
            ("33333333333333333333333333333333", "dns_33333333333333333333333333333333_e73581ab05a9",
             "_verify.api.retired.example.test", "TXT", '"example-verification"', False,
             {}, {"flatten_cname": None, "ipv4_only": None, "ipv6_only": None}),
        ]
        for record_id, label, name, record_type, content, proxied, api_settings, provider_settings in definitions:
            address = "cloudflare_dns_record." + label
            attrs = {"id": record_id, "zone_id": zone, "name": name, "type": record_type,
                     "content": content, "ttl": 1, "proxied": proxied,
                     "settings": api_settings, "tags": []}
            provider_before = dict(attrs, settings=provider_settings)
            remote_id = zone + "/" + record_id
            targets[remote_id] = {"address": address, "before": attrs, "provider_before": provider_before}
            state_resources.append({"mode": "managed", "type": "cloudflare_dns_record",
                "name": address.rpartition(".")[2], "instances": [{"attributes": copy.deepcopy(provider_before)}]})
            actual.append({key: value for key, value in attrs.items() if key != "zone_id"})
            ownership["records"][remote_id] = {
                "disposition": "approved_retirement", "expected_type": record_type, "address": address}
            ownership["inventory_ids"].append(remote_id)
        ownership["retirements"] = {"format_version": 1, "records": targets}
        snapshot = copy.deepcopy(ordinary_snapshot)
        snapshot["zones"][0]["records"].extend(actual)
        state = {"exists": True}
        state["sha256"] = hashlib.sha256(json.dumps({"resources": state_resources}).encode()).hexdigest()
        raw = json.dumps({"resources": state_resources}).encode()
        client = FakeR2(raw)
        state["sha256"] = hashlib.sha256(raw).hexdigest()
        return snapshot, scope, ownership, targets, source, state_resources, state, client

    def test_retirement_state_requires_all_exact_state_addresses_and_ids(self):
        _snapshot, _scope, ownership, _targets, _source, _resources, state, client = self.retirement_fixtures()
        resolved = pipeline.resolve_retirement_state(client, "bucket", state, ownership)
        self.assertNotEqual(resolved.get("retirement_status"), "completed")
        self.assertEqual(set(resolved["retirements"]["records"]), set(_targets))

        resources = json.loads(client.raw)["resources"]
        resources[1]["instances"][0]["attributes"]["settings"]["ipv4_only"] = False
        client.raw = json.dumps({"resources": resources}).encode()
        state["sha256"] = hashlib.sha256(client.raw).hexdigest()
        with self.assertRaisesRegex(SafeError, "before-values"):
            pipeline.resolve_retirement_state(client, "bucket", state, ownership)

        _snapshot, _scope, ownership, targets, _source, resources, state, client = self.retirement_fixtures()
        resources = json.loads(client.raw)["resources"]
        resources.pop()
        client.raw = json.dumps({"resources": resources}).encode()
        state["sha256"] = hashlib.sha256(client.raw).hexdigest()
        with self.assertRaisesRegex(SafeError, "only part"):
            pipeline.resolve_retirement_state(client, "bucket", state, ownership)

        third = targets[RETIREMENT_ZONE + "/33333333333333333333333333333333"]
        resources.append({"mode": "managed", "type": "cloudflare_dns_record", "name": "wrong",
                          "instances": [{"attributes": copy.deepcopy(third["provider_before"])}]})
        client.raw = json.dumps({"resources": resources}).encode()
        state["sha256"] = hashlib.sha256(client.raw).hexdigest()
        with self.assertRaisesRegex(SafeError, "unreviewed address"):
            pipeline.resolve_retirement_state(client, "bucket", state, ownership)

    def test_completed_retirement_allows_absence_but_rejects_reappearance(self):
        snapshot, scope, ownership, targets, _source, state_resources, state, client = self.retirement_fixtures()
        state_resources = state_resources[:0]
        raw = json.dumps({"resources": state_resources}).encode()
        client.raw = raw
        state["sha256"] = hashlib.sha256(raw).hexdigest()
        resolved = pipeline.resolve_retirement_state(client, "bucket", state, ownership)
        self.assertEqual(resolved["retirement_status"], "completed")
        self.assertTrue(set(targets).isdisjoint(resolved["records"]))
        self.assertTrue(set(targets).isdisjoint(resolved["inventory_ids"]))
        resolved["planned_creates"] = {}
        config = {"resource_addresses": [ADDRESS_OLD]}
        enforce_plan_policy("normal", plan(change(ADDRESS_OLD, ["no-op"])), {}, resolved, config)
        with self.assertRaises(PolicyError):
            enforce_plan_policy("normal", plan(change(targets[RETIREMENT_ZONE + "/11111111111111111111111111111111"]["address"], ["delete"])),
                                {}, resolved, config)
        future_address = "cloudflare_dns_record.future"
        resolved["planned_creates"] = {future_address: {"zone_id": RETIREMENT_ZONE, "expected_type": "A"}}
        config["resource_addresses"].append(future_address)
        enforce_plan_policy("normal", plan(change(future_address, ["create"]), change(ADDRESS_OLD, ["no-op"])),
                            {}, resolved, config)

        with self.assertRaisesRegex(SafeError, "exactly match"):
            validate_record_ownership(snapshot, scope, resolved)
        snapshot["zones"][0]["records"] = snapshot["zones"][0]["records"][:1]
        result = validate_record_ownership(snapshot, scope, resolved)
        self.assertEqual(result["retirement_count"], 0)

    def test_retirement_plan_apply_policy_and_final_inventory_share_exact_binding(self):
        snapshot, scope, ownership, targets, source, state_resources, state, client = self.retirement_fixtures()
        self.assertEqual(validate_record_ownership(snapshot, scope, ownership)["retirement_count"], 3)
        provider_shape_as_api = copy.deepcopy(snapshot)
        provider_shape_as_api["zones"][0]["records"][-1]["settings"] = targets[
            RETIREMENT_ZONE + "/33333333333333333333333333333333"]["provider_before"]["settings"]
        with self.assertRaises(SafeError):
            validate_record_ownership(provider_shape_as_api, scope, ownership)
        ownership["planned_creates"] = {}
        source["resource"]["cloudflare_dns_record"].pop("new")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, value in (("scope", scope), ("ownership", ownership), ("source", source)):
                (root / name).write_text(json.dumps(value), encoding="utf-8")
            with (patch("scripts.pipeline.SCOPE", root / "scope"),
                  patch("scripts.pipeline.OWNERSHIP", root / "ownership"),
                  patch("scripts.pipeline.SOURCE", root / "source"),
                  patch("scripts.pipeline.collect_inventory", return_value=snapshot),
                  patch.dict("scripts.pipeline.os.environ", {"R2_ACCOUNT_ID": ACCOUNT, "CLOUDFLARE_API_TOKEN": "dummy"})):
                _snapshot, _scope, pending, desired, _zones, _records, config = read_inputs("normal", client, "bucket", state)
                changes = []
                for retirement in targets.values():
                    item = change(retirement["address"], ["delete"])
                    item["change"].update({"before": copy.deepcopy(retirement["provider_before"]), "after": None})
                    changes.append(item)
                changes.append(change(ADDRESS_OLD, ["no-op"]))
                exact_plan = plan(*changes)
                enforce_plan_policy("normal", exact_plan, desired, pending, config)
                with self.assertRaises(PolicyError):
                    enforce_plan_policy("normal", plan(*changes[:-2], changes[-1]), desired, pending, config)
                future_address = "cloudflare_dns_record.future"
                pending_with_create = copy.deepcopy(pending)
                pending_with_create["planned_creates"] = {
                    future_address: {"zone_id": RETIREMENT_ZONE, "expected_type": "A"}}
                plan_with_create = plan(*changes[:-1], change(future_address, ["create"]), changes[-1])
                with self.assertRaises(PolicyError):
                    enforce_plan_policy("normal", plan_with_create, desired, pending_with_create,
                                        {"resource_addresses": config["resource_addresses"] + [future_address]})

                baseline = inventory_fingerprint(snapshot)
                with (patch("scripts.pipeline.collect_inventory", return_value=snapshot),
                      patch("scripts.pipeline.get_json", return_value={"object": {"sha": "c" * 40}}),
                      patch.dict("scripts.pipeline.os.environ", {"CLOUDFLARE_API_TOKEN": "dummy", "GITHUB_TOKEN": "dummy"})):
                    final_preapply_checks(scope, pending, baseline, "c" * 40)
                    drifted = copy.deepcopy(snapshot)
                    drifted["zones"][0]["records"][-1]["content"] = "different"
                    with patch("scripts.pipeline.collect_inventory", return_value=drifted), self.assertRaises(SafeError):
                        final_preapply_checks(scope, pending, baseline, "c" * 40)

    def test_import_state_appearing_during_init_stops_before_plan(self):
        client = FakeR2(None)
        with tempfile.TemporaryDirectory() as temp:
            def unexpected_init(command, cwd, log_path, env=None):
                self.assertEqual(command[1], "init")
                client.raw = json.dumps({"version": 4, "lineage": "unexpected", "serial": 1,
                    "resources": [], "outputs": {}}).encode()

            with (patch.object(pipeline, "verify_trigger"), patch.object(pipeline, "unseal_source"),
                  patch.object(pipeline, "r2_client", return_value=(client, BUCKET)),
                  patch.object(pipeline, "read_inputs", return_value=(None,) * 7),
                  patch.object(pipeline, "work_root", return_value=Path(temp)),
                  patch.object(pipeline, "get_json", return_value={"id": 7}),
                  patch.object(pipeline, "check_backend"),
                  patch.object(pipeline, "private_run", side_effect=unexpected_init) as tofu,
                  patch.object(pipeline, "PRIVATE", Path(temp)),
                  patch.dict(os.environ, {**IDENTITY, "TF_WORKSPACE": "default", "R2_ACCOUNT_ID": ACCOUNT,
                       "R2_STATE_BUCKET": BUCKET, "GITHUB_TOKEN": "synthetic"}, clear=True)):
                with self.assertRaises(pipeline.StateError):
                    pipeline.run_plan("import-only")
                self.assertEqual(tofu.call_count, 1)

    def test_import_retry_with_existing_empty_state_stops_before_init(self):
        empty = json.dumps({"version": 4, "lineage": "previous-bootstrap", "serial": 1,
                            "resources": [], "outputs": {}, "check_results": None}).encode()
        client = FakeR2(empty)
        with (patch.object(pipeline, "verify_trigger"), patch.object(pipeline, "unseal_source"),
              patch.object(pipeline, "r2_client", return_value=(client, BUCKET)),
              patch.object(pipeline, "read_inputs", return_value=(None,) * 7),
              patch.object(pipeline, "work_root") as work,
              patch.dict(os.environ, {**IDENTITY, "TF_WORKSPACE": "default"}, clear=True)):
            with self.assertRaisesRegex(SafeError, "empty R2 state"):
                pipeline.run_plan("import-only")
            work.assert_not_called()

    def test_saved_binary_plan_round_trips_through_private_artifact_and_apply(self):
        for mode in ("normal", "import-only"):
            with self.subTest(mode=mode):
                self.exercise_saved_binary_plan(mode)

    def exercise_saved_binary_plan(self, mode):
        snapshot, scope, ownership, source = fixtures()
        initial = {"lineage": "synthetic-lineage", "serial": 1, "resources": [{"mode": "managed",
            "type": "cloudflare_dns_record", "name": "old", "instances": [{"attributes": {"id": "old-id", "zone_id": ZONE}}]}]}
        if mode == "import-only":
            ownership["planned_creates"] = {}
            del source["resource"]["cloudflare_dns_record"]["new"]
            client = FakeR2(None)
            plan_json = plan(change(ADDRESS_OLD, ["no-op"], ZONE + "/old-id"))
        else:
            client = FakeR2(json.dumps(initial).encode())
            plan_json = plan(change(ADDRESS_NEW, ["create"]), change(ADDRESS_OLD, ["no-op"]))
        binary = b"\x00\xffsynthetic saved plan\x80"
        sha = "c" * 40
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "live").mkdir()
            (root / "scripts").mkdir()
            for source_file in ("versions.tf", "backend.tf", ".terraform.lock.hcl"):
                (root / source_file).write_bytes((pipeline.ROOT / source_file).read_bytes())
            (root / "scripts" / "plan_policy.py").write_bytes((pipeline.ROOT / "scripts" / "plan_policy.py").read_bytes())
            bundle = json.dumps({"format_version": 1, "records": source, "ownership": ownership,
                                 "account_scope": scope}).encode()
            (root / "live" / "dns-source.json.age").write_bytes(b"age-test:" + bundle[::-1])
            private = root / ".private" / "pipeline"
            unsealed = private / "source"
            git_stage_all(root)
            commands = []

            def fake_tofu(command, cwd, log_path, env=None):
                commands.append(command[1])
                self.assertNotIn("DNS_AGE_IDENTITY", os.environ)
                self.assertNotIn("DNS_AGE_IDENTITY", env or {})
                if command[1] == "plan":
                    Path(next(arg[5:] for arg in command if arg.startswith("-out="))).write_bytes(binary)
                elif command[1] == "show":
                    log_path.write_text(json.dumps(plan_json))
                elif command[1] == "apply":
                    self.assertEqual(Path(command[-1]).read_bytes(), binary)
                    self.assertEqual(env["CLOUDFLARE_API_TOKEN"], "read-token" if mode == "import-only" else "write-token")
                    client.raw = json.dumps({**initial, "serial": 2}).encode()

            env = {**IDENTITY, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                   "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER,
                   "GITHUB_RUN_ATTEMPT": "1", "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
                   "GITHUB_RUN_ID": "21", "GITHUB_SHA": sha, "GITHUB_TOKEN": "synthetic",
                   "CLOUDFLARE_API_TOKEN": "read-token", "AWS_ACCESS_KEY_ID": "synthetic",
                   "AWS_SECRET_ACCESS_KEY": "synthetic", "R2_ACCOUNT_ID": ACCOUNT,
                   "R2_STATE_BUCKET": BUCKET, "R2_STATE_KEY": "dns/production.tfstate",
                   "TF_WORKSPACE": "default", "DNS_AGE_IDENTITY": AGE_IDENTITY}
            with (patch.object(pipeline, "ROOT", root), patch.object(pipeline, "PRIVATE", private),
                  patch.object(pipeline, "SOURCE_DIR", unsealed),
                  patch.object(pipeline, "SOURCE", unsealed / "zones" / "records.tf.json"),
                  patch.object(pipeline, "SCOPE", unsealed / "account-scope.json"),
                  patch.object(pipeline, "OWNERSHIP", unsealed / "ownership.json"),
                  patch("scripts.sealed_source.decrypt_file", side_effect=fake_decrypt),
                  patch.object(pipeline, "r2_client", return_value=(client, BUCKET)),
                  patch.object(pipeline, "collect_inventory", return_value=snapshot),
                  patch.object(pipeline, "check_backend"), patch.object(pipeline, "private_run", side_effect=fake_tofu),
                  patch.object(pipeline, "encrypt_file", side_effect=fake_encrypt),
                  patch.object(pipeline, "decrypt_file", side_effect=fake_decrypt),
                  patch.dict(os.environ, env, clear=True)):
                with patch.object(pipeline, "get_json", return_value={"id": 7}):
                    pipeline.run_plan(mode)
                self.assertNotIn("DNS_AGE_IDENTITY", os.environ)
                self.assertEqual(json.loads((unsealed / "ownership.json").read_text()), ownership)
                self.assertEqual((private / "dns.tfplan").read_bytes(), binary)
                manifest_bytes = (private / "manifest.json").read_bytes()
                manifest = json.loads(manifest_bytes)
                self.assertEqual(manifest["bootstrap_absent_before_init"], True if mode == "import-only" else None)
                self.assertEqual(manifest["state"]["exists"], mode != "import-only")
                self.assertNotEqual((private / "dns.tfplan.age").read_bytes(), binary)
                archive_buffer = io.BytesIO()
                with zipfile.ZipFile(archive_buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr("dns.tfplan.age", (private / "dns.tfplan.age").read_bytes())
                    archive.writestr("manifest.json.age", (private / "manifest.json.age").read_bytes())
                archive_bytes = archive_buffer.getvalue()
                digest = "sha256:" + hashlib.sha256(archive_bytes).hexdigest()
                plan_sha = hashlib.sha256(binary).hexdigest()
                marker = f"dns-apply|plan_run=21|artifact_id=33|plan_sha={plan_sha}|mode={mode}"
                os.environ.update({"GITHUB_RUN_ID": "99", "GITHUB_RUN_NAME": marker,
                    "PLAN_RUN_ID": "21", "PLAN_ARTIFACT_ID": "33", "PLAN_SOURCE_SHA": sha,
                    "PLAN_SHA256": plan_sha, "PLAN_CONFIRMATION": f"APPLY {plan_sha} {mode}",
                    "DNS_APPLY_CLOUDFLARE_WRITE_TOKEN": "write-token", "DNS_AGE_IDENTITY": AGE_IDENTITY})
                producer = {"id": 21, "event": "workflow_dispatch", "head_branch": "main", "head_sha": sha,
                    "run_attempt": 1, "status": "completed", "conclusion": "success", "workflow_id": 7,
                    "actor": {"login": OWNER}, "triggering_actor": {"login": OWNER},
                    "repository": {"id": REPOSITORY_ID}}
                current = {**producer, "id": 99, "workflow_id": 8, "display_title": marker}

                def pipeline_api(path, _token):
                    if path.endswith("dns-plan.yml"):
                        return {"id": 7}
                    if path.endswith("dns-apply.yml"):
                        return {"id": 8}
                    if path.endswith("git/ref/heads/main"):
                        return {"object": {"sha": sha}}
                    if path.endswith("actions/runs/99"):
                        return current
                    raise AssertionError(path)

                def github_api(path, _token):
                    if path.endswith("actions/runs/21"):
                        return producer
                    if path.endswith(REPOSITORY):
                        return {"id": REPOSITORY_ID}
                    if path.endswith("actions/artifacts/33"):
                        return {"id": 33, "name": "dns-plan-21", "expired": False,
                            "workflow_run": {"id": 21}, "digest": digest}
                    if "/runs?" in path:
                        return {"total_count": 1, "workflow_runs": [current]}
                    raise AssertionError(path)

                with (patch.object(pipeline, "get_json", side_effect=pipeline_api),
                      patch("scripts.github_api.get_json", side_effect=github_api),
                      patch("scripts.github_api.download_archive", return_value=archive_bytes)):
                    pipeline.run_apply(mode)
                self.assertEqual(commands, ["init", "plan", "show", "init", "show", "apply"])
                self.assertNotIn("DNS_AGE_IDENTITY", os.environ)
                self.assertEqual((private / "dns.tfplan").read_bytes(), binary)

    def test_normal_create_then_state_resolves_remote_identity_without_source_edit(self):
        snapshot, scope, ownership, source = fixtures()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for filename, value in (("account-scope.json", scope), ("ownership.json", ownership),
                                    ("records.tf.json", source)):
                (root / filename).write_text(json.dumps(value), encoding="utf-8")
            with (patch("scripts.pipeline.SCOPE", root / "account-scope.json"),
                  patch("scripts.pipeline.OWNERSHIP", root / "ownership.json"),
                  patch("scripts.pipeline.SOURCE", root / "records.tf.json"),
                  patch("scripts.pipeline.collect_inventory", return_value=snapshot),
                  patch.dict("scripts.pipeline.os.environ", {"R2_ACCOUNT_ID": ACCOUNT, "CLOUDFLARE_API_TOKEN": "dummy"})):
                _, _, reviewed, desired, _, _, config = read_inputs("normal", FakeR2(b""), "bucket", {"exists": False})
                self.assertEqual(config["resource_addresses"], [ADDRESS_NEW, ADDRESS_OLD])
                enforce_plan_policy("normal", plan(change(ADDRESS_NEW, ["create"]), change(ADDRESS_OLD, ["no-op"])),
                                    desired, reviewed, config)
                with self.assertRaises(PolicyError):
                    enforce_plan_policy("normal", plan(change(ADDRESS_OLD, ["no-op"])), desired, reviewed, config)

                state = {"resources": [{"mode": "managed", "type": "cloudflare_dns_record", "name": "new",
                    "instances": [{"attributes": {"id": "new-id", "zone_id": ZONE}}]}]}
                raw = json.dumps(state).encode()
                snapshot["zones"][0]["records"].append({"id": "new-id", "type": "A", "name": "new.example.test",
                    "content": "192.0.2.2", "ttl": 300, "meta": {}})
                _, _, resolved, desired, _, _, config = read_inputs("normal", FakeR2(raw), "bucket",
                    {"exists": True, "sha256": hashlib.sha256(raw).hexdigest()})
                self.assertEqual(resolved["planned_creates"], {})
                self.assertIn(ZONE + "/new-id", resolved["records"])
                self.assertEqual(len(desired["import"]), 2)
                enforce_plan_policy("normal", plan(change(ADDRESS_NEW, ["no-op"]), change(ADDRESS_OLD, ["no-op"])),
                                    desired, resolved, config)
                self.assertEqual(json.loads((root / "ownership.json").read_text()), ownership)

    def test_import_plan_requires_full_address_and_remote_id_set(self):
        _, _, ownership, source = fixtures()
        valid = plan(change(ADDRESS_OLD, ["no-op"], ZONE + "/old-id"))
        enforce_plan_policy("import-only", valid, source, ownership, {})
        with self.assertRaises(PolicyError):
            enforce_plan_policy("import-only", plan(change(ADDRESS_OLD, ["no-op"], ZONE + "/substitute")),
                                source, ownership, {})

    def test_r2_account_must_match_reviewed_cloudflare_scope(self):
        snapshot, scope, ownership, source = fixtures()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, value in (("scope", scope), ("ownership", ownership), ("source", source)):
                (root / name).write_text(json.dumps(value), encoding="utf-8")
            with (patch("scripts.pipeline.SCOPE", root / "scope"), patch("scripts.pipeline.OWNERSHIP", root / "ownership"),
                  patch("scripts.pipeline.SOURCE", root / "source"),
                  patch("scripts.pipeline.collect_inventory", return_value=snapshot),
                  patch.dict("scripts.pipeline.os.environ", {"R2_ACCOUNT_ID": "c" * 32, "CLOUDFLARE_API_TOKEN": "dummy"})):
                with self.assertRaises(SafeError):
                    read_inputs("normal", FakeR2(b""), "bucket", {"exists": False})

    def test_ordinary_record_becoming_worker_owned_blocks_plan(self):
        snapshot, scope, ownership, source = fixtures()
        snapshot["zones"][0]["records"][0]["meta"] = {"read_only": True, "origin_worker_id": "worker-1"}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, value in (("scope", scope), ("ownership", ownership), ("source", source)):
                (root / name).write_text(json.dumps(value), encoding="utf-8")
            with (patch("scripts.pipeline.SCOPE", root / "scope"), patch("scripts.pipeline.OWNERSHIP", root / "ownership"),
                  patch("scripts.pipeline.SOURCE", root / "source"),
                  patch("scripts.pipeline.collect_inventory", return_value=snapshot),
                  patch.dict("scripts.pipeline.os.environ", {"R2_ACCOUNT_ID": ACCOUNT, "CLOUDFLARE_API_TOKEN": "dummy"})):
                with self.assertRaises(SafeError):
                    read_inputs("normal", FakeR2(b""), "bucket", {"exists": False})

    def test_failed_prior_apply_with_matching_display_title_blocks_replay(self):
        marker = "dns-apply|plan_run=21|artifact_id=33|plan_sha=" + "a" * 64 + "|mode=normal"
        rows = {"total_count": 1, "workflow_runs": [{"id": 98, "name": "Apply approved private DNS plan",
                                   "display_title": marker, "conclusion": "failure", "created_at": "2026-11-03T12:00:00Z"}]}
        with patch("scripts.github_api.get_json", return_value=rows):
            with self.assertRaises(ArtifactError):
                verify_not_previously_applied("21", "33", "a" * 64, "normal", "99", 7, "dummy", "2026-11-03T12:00:00Z")

    def test_replay_history_truncated_against_total_count_fails_closed(self):
        for total in (2, 1000):
            count = 100 if total == 1000 else 1
            rows = {"total_count": total, "workflow_runs": [
                {"id": 99 + index, "display_title": "other"} for index in range(count)]}
            with self.subTest(total=total), patch("scripts.github_api.get_json", return_value=rows):
                with self.assertRaises(ArtifactError):
                    verify_not_previously_applied("21", "33", "a" * 64, "normal", "99", 7, "dummy", "2026-11-03T12:00:00Z")

    def test_late_dns_drift_or_main_advance_aborts_before_apply(self):
        snapshot, scope, ownership, _ = fixtures()
        baseline = inventory_fingerprint(snapshot)
        with (patch("scripts.pipeline.collect_inventory", return_value=snapshot),
              patch("scripts.pipeline.get_json", return_value={"object": {"sha": "c" * 40}}),
              patch.dict("scripts.pipeline.os.environ", {"CLOUDFLARE_API_TOKEN": "dummy", "GITHUB_TOKEN": "dummy"})):
            final_preapply_checks(scope, ownership, baseline, "c" * 40)
            with self.assertRaises(SafeError):
                final_preapply_checks(scope, ownership, baseline, "d" * 40)
        drifted = copy.deepcopy(snapshot)
        drifted["zones"][0]["records"][0]["content"] = "192.0.2.99"
        with (patch("scripts.pipeline.collect_inventory", return_value=drifted),
              patch("scripts.pipeline.get_json", return_value={"object": {"sha": "c" * 40}}),
              patch.dict("scripts.pipeline.os.environ", {"CLOUDFLARE_API_TOKEN": "dummy", "GITHUB_TOKEN": "dummy"})):
            with self.assertRaises(SafeError):
                final_preapply_checks(scope, ownership, baseline, "c" * 40)


class SealedSourcePlanTests(unittest.TestCase):
    """The plan runner reads its source only from the sealed bundle and fails closed around it."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        _snapshot, scope, ownership, source = fixtures()
        bundle = json.dumps({"format_version": 1, "records": source, "ownership": ownership,
                             "account_scope": scope}).encode()
        (self.root / "live").mkdir()
        self.bundle = self.root / "live" / "dns-source.json.age"
        self.bundle.write_bytes(b"age-test:" + bundle[::-1])
        (self.root / "README.md").write_text("Nothing private here.\n")
        self.unsealed = self.root / ".private" / "pipeline" / "source"
        self.env = {**IDENTITY, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                    "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER, "GITHUB_RUN_ATTEMPT": "1",
                    "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID), "TF_WORKSPACE": "default",
                    "DNS_AGE_IDENTITY": AGE_IDENTITY}

    def plan(self, decrypt=fake_decrypt):
        patches = [patch.object(pipeline, "ROOT", self.root), patch.object(pipeline, "SOURCE_DIR", self.unsealed),
                   patch.object(pipeline, "r2_client", side_effect=AssertionError("reached state credentials")),
                   patch.object(pipeline, "private_run", side_effect=AssertionError("OpenTofu ran")),
                   patch.dict(os.environ, self.env, clear=True)]
        if decrypt is not None:
            patches.append(patch("scripts.sealed_source.decrypt_file", side_effect=decrypt))
        git_stage_all(self.root)
        with contextlib.ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            pipeline.run_plan("normal")

    def test_pipeline_reads_exactly_the_files_that_unsealing_writes(self):
        members = pipeline.sealed_source.MEMBERS
        self.assertEqual(pipeline.SOURCE_DIR, pipeline.PRIVATE / "source")
        self.assertEqual((pipeline.SOURCE, pipeline.OWNERSHIP, pipeline.SCOPE),
                         tuple(pipeline.SOURCE_DIR / members[name] for name in ("records", "ownership", "account_scope")))

    def test_clean_tree_unseals_then_proceeds_to_state(self):
        with self.assertRaisesRegex(AssertionError, "reached state credentials"):
            self.plan()
        self.assertTrue((self.unsealed / "zones" / "records.tf.json").is_file())

    def test_missing_identity_or_bundle_stops_before_state_and_opentofu(self):
        del self.env["DNS_AGE_IDENTITY"]
        with self.assertRaisesRegex(SafeError, "could not be decrypted"):
            self.plan(decrypt=None)
        self.env["DNS_AGE_IDENTITY"] = AGE_IDENTITY
        self.bundle.unlink()
        with self.assertRaisesRegex(SafeError, "could not be decrypted"):
            self.plan(decrypt=None)
        self.assertFalse(self.unsealed.exists())

    def test_real_identifier_in_a_tracked_file_stops_the_plan_without_printing_it(self):
        (self.root / "README.md").write_text("fine\nzone is EXAMPLE.test here\n")
        with self.assertRaises(SafeError) as raised:
            self.plan()
        self.assertIn("README.md:2", str(raised.exception))
        self.assertNotIn("example.test", str(raised.exception).lower())

    def test_identifier_staged_then_hidden_by_an_unstaged_edit_still_stops_the_plan(self):
        (self.root / "README.md").write_text("zone is example.test\n")
        git_stage_all(self.root)
        (self.root / "README.md").write_text("Nothing private here.\n")
        with patch.object(sys.modules[__name__], "git_stage_all"):
            with self.assertRaisesRegex(SafeError, r"README\.md:1"):
                self.plan()

    def test_untrusted_dispatch_is_rejected_before_the_identity_is_used(self):
        self.env["GITHUB_ACTOR"] = "someone-else"
        with self.assertRaises(ArtifactError):
            self.plan(decrypt=lambda *_args: self.fail("identity was used"))
        self.assertFalse(self.unsealed.exists())


if __name__ == "__main__":
    unittest.main()
