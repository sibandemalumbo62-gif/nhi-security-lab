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
        for action in (
            [statement["Action"]]
            if isinstance(statement["Action"], str)
            else statement["Action"]
        )
    }


class TestPolicyComparison(unittest.TestCase):

    def test_over_permissive_policy_has_more_actions(self):
        safe = load_policy("agent-read-only-s3.json")
        unsafe = load_policy("agent-over-permissive-s3.json")

        safe_actions = get_actions(safe)
        unsafe_actions = get_actions(unsafe)

        self.assertGreater(
            len(unsafe_actions),
            len(safe_actions),
            "The vulnerable policy should grant more unique actions "
            "than the hardened policy."
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
