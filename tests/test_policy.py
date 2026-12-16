"""Static least-privilege checks for the Day 2 S3 policy lab.

These tests validate policy-document structure and intended scope. They do not
simulate AWS authorization or prove the effective permissions of an AWS role.
"""
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SAFE_PATH = ROOT / "policies" / "agent-read-only-s3.json"
UNSAFE_PATH = ROOT / "policies" / "agent-over-permissive-s3.json"
BUCKET = "nhi-lab-demo-data"
PREFIX = "reports/"
OBJECT_ARN = f"arn:aws:s3:::{BUCKET}/{PREFIX}*"
BUCKET_ARN = f"arn:aws:s3:::{BUCKET}"


def load_policy(path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def statements(policy):
    return policy.get("Statement", [])


def actions(statement):
    value = statement.get("Action", [])
    return [value] if isinstance(value, str) else value


def resources(statement):
    value = statement.get("Resource", [])
    return [value] if isinstance(value, str) else value


class SafePolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy(SAFE_PATH)
        cls.statements = statements(cls.policy)

    def test_policy_has_supported_version(self):
        self.assertEqual(self.policy.get("Version"), "2012-10-17")

    def test_only_allow_statements_exist(self):
        self.assertTrue(self.statements)
        self.assertTrue(all(s.get("Effect") == "Allow" for s in self.statements))

    def test_no_wildcard_resource(self):
        for statement in self.statements:
            self.assertNotIn("*", resources(statement))

    def test_only_required_s3_actions_are_allowed(self):
        granted = {action for statement in self.statements for action in actions(statement)}
        self.assertEqual(granted, {"s3:GetObject", "s3:ListBucket"})

    def test_object_read_is_limited_to_reports_prefix(self):
        matching = [
            s for s in self.statements
            if "s3:GetObject" in actions(s)
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(resources(matching[0]), [OBJECT_ARN])

    def test_bucket_listing_is_limited_to_named_bucket(self):
        matching = [
            s for s in self.statements
            if "s3:ListBucket" in actions(s)
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(resources(matching[0]), [BUCKET_ARN])

    def test_list_bucket_has_reports_prefix_condition(self):
        matching = [
            s for s in self.statements
            if "s3:ListBucket" in actions(s)
        ]
        condition = matching[0].get("Condition", {})
        self.assertEqual(
            condition.get("StringLike", {}).get("s3:prefix"),
            ["reports/", "reports/*"]
        )

    def test_no_write_delete_or_bucket_enumeration_actions(self):
        forbidden = {
            "s3:PutObject", "s3:DeleteObject", "s3:DeleteBucket",
            "s3:CreateBucket", "s3:ListAllMyBuckets", "s3:PutBucketPolicy",
            "s3:PutBucketAcl"
        }
        granted = {action for statement in self.statements for action in actions(statement)}
        self.assertTrue(granted.isdisjoint(forbidden))


class UnsafeComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy(UNSAFE_PATH)
        cls.statements = statements(cls.policy)

    def test_unsafe_example_is_marked_as_allow(self):
        self.assertTrue(self.statements)
        self.assertTrue(all(s.get("Effect") == "Allow" for s in self.statements))

    def test_unsafe_example_contains_wildcard_resource(self):
        self.assertTrue(any("*" in resources(s) for s in self.statements))

    def test_unsafe_example_allows_write_and_delete(self):
        granted = {action for statement in self.statements for action in actions(statement)}
        self.assertTrue({"s3:PutObject", "s3:DeleteObject"}.issubset(granted))

    def test_unsafe_example_allows_account_bucket_enumeration(self):
        granted = {action for statement in self.statements for action in actions(statement)}
        self.assertIn("s3:ListAllMyBuckets", granted)


if __name__ == "__main__":
    unittest.main(verbosity=2)
