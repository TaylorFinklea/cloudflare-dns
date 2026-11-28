import copy
import unittest

from scripts.live_inventory import inventory_fingerprint


class LiveInventoryFingerprintTests(unittest.TestCase):
    def test_ignores_order_and_generated_timestamps_but_detects_remote_dns_change(self):
        base = {"generated_at": "now", "zones": [
            {"id": "z2", "account_id": "a", "name": "b.test", "status": "active", "records": [
                {"id": "r2", "name": "b.test", "type": "A", "content": "192.0.2.2", "created_on": "one"},
            ]},
            {"id": "z1", "account_id": "a", "name": "a.test", "status": "active", "records": [
                {"id": "r1", "name": "a.test", "type": "A", "content": "192.0.2.1", "modified_on": "one"},
            ]},
        ]}
        reordered = copy.deepcopy(base)
        reordered["generated_at"] = "later"
        reordered["zones"].reverse()
        reordered["zones"][1]["records"][0]["created_on"] = "later"
        self.assertEqual(inventory_fingerprint(base), inventory_fingerprint(reordered))
        changed = copy.deepcopy(base)
        changed["zones"][0]["records"][0]["content"] = "192.0.2.3"
        self.assertNotEqual(inventory_fingerprint(base), inventory_fingerprint(changed))


if __name__ == "__main__":
    unittest.main()
