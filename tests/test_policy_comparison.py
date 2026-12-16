import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
POLICIES = ROOT / "policies"


def load_policy(filename):
    with (POLICIES / filename).open("r", encoding="utf-8-sig") as file:
        return json.load(file)


def get_actions(policy):
    return {
        action
        for statement in policy["Statement"]
        for action in statement["Action"]
    }


class TestPolicyComparison(unittest.TestCase):

    def setUp(self):
        self.safe = load_policy("agent-read-only-s3.json")
        self.unsafe = load_policy("agent-over-permissive-s3.json")

    def test_over_permissive_policy_has_more_actions(self):
        safe_actions = get_actions(self.safe)
        unsafe_actions = get_actions(self.unsafe)

        self.assertGreater(len(unsafe_actions), len(safe_actions))

    def test_over_permissive_policy_allows_uploads(self):
        self.assertIn("s3:PutObject", get_actions(self.unsafe))

    def test_over_permissive_policy_allows_deletion(self):
        self.assertIn("s3:DeleteObject", get_actions(self.unsafe))

    def test_read_only_policy_does_not_grant_uploads(self):
        self.assertNotIn("s3:PutObject", get_actions(self.safe))

    def test_read_only_policy_does_not_grant_deletion(self):
        self.assertNotIn("s3:DeleteObject", get_actions(self.safe))

    def test_over_permissive_policy_uses_wildcard_resources(self):
        for statement in self.unsafe["Statement"]:
            self.assertEqual(statement["Resource"], "*")

    def test_read_only_policy_uses_restricted_resources(self):
        for statement in self.safe["Statement"]:
            self.assertNotEqual(statement["Resource"], "*")


if __name__ == "__main__":
    unittest.main(verbosity=2)
