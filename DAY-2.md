# Day 2 - Least-Privilege S3 Permissions for an AI Agent

## Goal

Reduce the damage an AI agent could cause if its credentials or tool access
were misused. This lab compares an intentionally over-permissive S3 policy
with a narrowly scoped read-only policy.

## Scenario

The example agent needs to read report objects from one approved bucket:

- Bucket: `nhi-lab-demo-data`
- Allowed object prefix: `reports/`
- Required operations: read objects and list that prefix
- Not required: upload, delete, or enumerate other buckets.

These resource names are illustrative. The local tests do not create AWS
resources or make live AWS API calls.

## Policy files

| File | Purpose |
|---|---|
| `policies/agent-over-permissive-s3.json` | Intentionally unsafe comparison policy. |
| `policies/agent-read-only-s3.json` | Hardened least-privilege policy. |

## Automated tests

| Test file | Coverage |
|---|---|
| `tests/test_policy.py` | 12 checks of policy structure, actions, resources, and conditions. |
| `tests/test_policy_comparison.py` | 1 check comparing the number of unique S3 actions. |

**Total: 13 tests.**

The comparison confirms that the intentionally over-permissive example
allows more unique S3 actions than the hardened policy.

## Running the tests

From the repository root in PowerShell:

```powershell
py -m unittest discover -s tests -v
```

Expected result: `Ran 13 tests` followed by `OK`.

To run the Day 2 evidence script:

```powershell
.\scripts\run_day2_tests.ps1
```

## Evidence

The `evidence/day-2/` directory contains:

- `test-results.txt` - full output from the 13-test suite.
- `comparison-results.txt` - output from the dedicated comparison test.
- `README.md` - explanation of the evidence and its limitations.

## Important security limits

- These are static policy-document tests, not an AWS policy simulator.
- Passing tests do not prove the effective permissions of a deployed role.
- AWS authorization can also be affected by resource-based policies,
  permissions boundaries, session policies, service control policies,
  and explicit denies.
- The example bucket name must be replaced and reviewed before any real
  deployment.
- The over-permissive policy is deliberately unsafe. Never attach it to a
  real IAM user, role, workload, or agent.
- No AWS account, credentials, or live AWS resources are required.

## Completion criteria

- [x] Create an intentionally over-permissive comparison policy.
- [x] Create a read-only policy limited to one bucket and approved prefix.
- [x] Test allowed actions and resource scope.
- [x] Test that write, delete, and broad bucket enumeration are absent.
- [x] Compare the permissions of the two policies automatically.
- [x] Save test output and evidence.
- [x] Document what the tests do and do not establish.
