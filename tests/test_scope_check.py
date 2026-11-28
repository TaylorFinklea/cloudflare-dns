import unittest

from scripts.cloudflare_dns import SafeError
from scripts.scope_check import validate_scope


class ScopeCheckTests(unittest.TestCase):
    def setUp(self):
        self.scope = {"format_version": 1, "scope_complete": True, "account_id": "account-a", "zones": [
            {"id": "zone-active", "name": "active.test", "status": "active", "disposition": "adopt"},
            {"id": "zone-moved", "name": "moved.test", "status": "moved", "disposition": "outside_scope", "reason": "Confirmed moved domain."},
        ]}
        self.snapshot = {"format_version": 1, "zones": [
            {"id": "zone-active", "name": "active.test", "status": "active", "account_id": "account-a", "records": []},
            {"id": "zone-moved", "name": "moved.test", "status": "moved", "account_id": "account-a", "records": []},
        ]}

    def test_requires_exact_complete_account_zone_and_status_set(self):
        result = validate_scope(self.snapshot, self.scope)
        self.assertEqual((result["zone_count"], result["adopted_zone_count"], result["outside_scope_count"]), (2, 1, 1))
        changes = [
            {**self.snapshot, "zones": self.snapshot["zones"][:1]},
            {**self.snapshot, "zones": [dict(self.snapshot["zones"][0], account_id="other")] + self.snapshot["zones"][1:]},
            {**self.snapshot, "zones": [dict(self.snapshot["zones"][0], status="pending")] + self.snapshot["zones"][1:]},
            {**self.snapshot, "zones": self.snapshot["zones"] + [self.snapshot["zones"][0]]},
        ]
        for value in changes:
            with self.subTest(value=value), self.assertRaises(SafeError):
                validate_scope(value, self.scope)

    def test_rejects_incomplete_scope_and_unexplained_nonactive_zone(self):
        with self.assertRaises(SafeError):
            validate_scope(self.snapshot, dict(self.scope, scope_complete=False))
        bad = {**self.scope, "zones": [self.scope["zones"][0], {**self.scope["zones"][1], "reason": ""}]}
        with self.assertRaises(SafeError):
            validate_scope(self.snapshot, bad)


if __name__ == "__main__":
    unittest.main()
