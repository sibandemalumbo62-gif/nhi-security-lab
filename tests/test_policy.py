import json
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
POLICY_FILE = PROJECT_ROOT / "policies" / "agent-read-only-s3.json"


def load_policy():
    with POLICY_FILE.open("r", encoding="utf-8-sig") as file:
        return json.load(file)


class TestAgentReadOnlyS3Policy(unittest.TestCase):

    def setUp(self):
        self.policy = load_policy()
        self.statements = self.policy["Statement"]

    def test_policy_uses_iam_policy_version(self):
        self.assertEqual(self.policy["Version"], "2012-10-17")

    def test_only_expected_permissions_are_granted(self):
        actions = {
            action
            for statement in self.statements
            for action in statement["Action"]
        }

        self.assertEqual(actions, {"s3:GetObject", "s3:ListBucket"})

    def test_read_permission_is_limited_to_reports(self):
        read_statement = next(
            statement for statement in self.statements
            if statement["Sid"] == "AllowReadingApprovedReports"
        )

        self.assertEqual(read_statement["Effect"], "Allow")
        self.assertEqual(read_statement["Action"], ["s3:GetObject"])
        self.assertEqual(
            read_statement["Resource"],
            "arn:aws:s3:::nhi-lab-demo-data/reports/*"
        )

    def test_list_permission_uses_bucket_resource(self):
        list_statement = next(
            statement for statement in self.statements
            if statement["Sid"] == "AllowListingApprovedReports"
        )

        self.assertEqual(list_statement["Effect"], "Allow")
        self.assertEqual(list_statement["Action"], ["s3:ListBucket"])
        self.assertEqual(
            list_statement["Resource"],
            "arn:aws:s3:::nhi-lab-demo-data"
        )

    def test_list_permission_has_reports_prefix_condition(self):
        list_statement = next(
            statement for statement in self.statements
            if statement["Sid"] == "AllowListingApprovedReports"
        )

        condition = list_statement["Condition"]

        self.assertEqual(
            condition["StringLike"]["s3:prefix"],
            ["reports/", "reports/*"]
        )

    def test_write_and_delete_actions_are_not_granted(self):
        actions = {
            action
            for statement in self.statements
            for action in statement["Action"]
        }

        forbidden_actions = {
            "s3:PutObject",
            "s3:DeleteObject",
            "s3:DeleteBucket",
            "s3:PutBucketPolicy"
        }

        self.assertTrue(actions.isdisjoint(forbidden_actions))


if __name__ == "__main__":
    unittest.main(verbosity=2)
