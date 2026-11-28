import unittest

from scripts import settings
from support import AGE_RECIPIENT, BUCKET, IDENTITY, OWNER, REPOSITORY, REPOSITORY_ID, STATE_KEY


class SettingsTests(unittest.TestCase):
    def test_configured_identity_is_returned(self):
        self.assertEqual(settings.owner_login(IDENTITY), OWNER)
        self.assertEqual(settings.repository_id(IDENTITY), REPOSITORY_ID)
        self.assertEqual(settings.repository(IDENTITY), REPOSITORY)
        self.assertEqual(settings.state_bucket(IDENTITY), BUCKET)
        self.assertEqual(settings.state_key(IDENTITY), STATE_KEY)
        self.assertEqual(settings.age_recipient(IDENTITY), AGE_RECIPIENT)

    def test_unset_settings_fail_closed(self):
        for lookup in (settings.owner_login, settings.repository_id, settings.repository,
                       settings.state_bucket, settings.state_key, settings.age_recipient):
            with self.subTest(lookup=lookup.__name__), self.assertRaises(settings.SettingsError):
                lookup({})

    def test_malformed_settings_are_rejected(self):
        cases = {
            "DNS_OWNER_LOGIN": ("-owner", "owner name", "a" * 40),
            "DNS_REPOSITORY_ID": ("0", "12a", "-1", " 1"),
            "GITHUB_REPOSITORY": ("owner", "owner/repo/extra", "../repo"),
            "R2_STATE_BUCKET": ("Upper", "a", "bucket_name"),
            "R2_STATE_KEY": ("state.json", "/dns/state.tfstate", "dns/../state.tfstate", "history/x.tfstate",
                             "probe/x.tfstate", "dns//state.tfstate"),
            "DNS_AGE_RECIPIENT": ("age1short", "AGE-SECRET-KEY-1" + "Q" * 58, "age1" + "Q" * 58),
        }
        lookups = {"DNS_OWNER_LOGIN": settings.owner_login, "DNS_REPOSITORY_ID": settings.repository_id,
                   "GITHUB_REPOSITORY": settings.repository, "R2_STATE_BUCKET": settings.state_bucket,
                   "R2_STATE_KEY": settings.state_key, "DNS_AGE_RECIPIENT": settings.age_recipient}
        for name, values in cases.items():
            for value in values:
                with self.subTest(name=name, value=value), self.assertRaises(settings.SettingsError):
                    lookups[name](dict(IDENTITY, **{name: value}))


if __name__ == "__main__":
    unittest.main()
