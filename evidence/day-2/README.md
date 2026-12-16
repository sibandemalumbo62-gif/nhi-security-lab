# Day 2 Evidence

Run the complete Day 2 test suite from the repository root:

- Command: .\scripts\run_day2_tests.ps1

The evidence files are:

- test-results.txt — captured output from the complete Python unit-test suite.
- comparison-results.txt — captured output from the dedicated policy comparison test.

These tests statically inspect policy JSON documents. They do not execute
AWS authorization requests or validate the effective permissions of a
deployed IAM principal.

The vulnerable policy is an intentionally unsafe teaching example and
must not be attached to a real AWS IAM principal.
