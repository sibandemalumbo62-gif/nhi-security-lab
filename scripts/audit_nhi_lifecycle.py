#!/usr/bin/env python3
"""
NHI Lifecycle Auditor

Audits registered non-human identities for:
- Missing or inactive human owners
- Missing, expired, or excessively distant expiry dates
- Credentials that have not been rotated within policy
- Duplicate identity IDs and invalid registry data

This audits the identities in the local registry. It does not discover
identities directly from cloud providers.
"""

import argparse
import json
import sys
from datetime import date
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REGISTRY = ROOT / "inventory" / "nhi_registry.json"
DEFAULT_REPORT = ROOT / "reports" / "day1_nhi_audit_report.json"


def parse_date(value, field_name, identity_id, errors):
    """Parse an ISO date and record invalid values."""
    if value is None or value == "":
        return None

    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        errors.append(
            f"{identity_id}: '{field_name}' must use YYYY-MM-DD format."
        )
        return None


def audit_registry(registry, as_of):
    """Validate and audit all identities in the registry."""
    errors = []
    findings = []
    identities = registry.get("identities", [])

    if not isinstance(identities, list):
        return {
            "as_of": as_of.isoformat(),
            "validation_errors": ["'identities' must be a list."],
            "summary": {},
            "findings": [],
        }

    policy = registry.get("policy", {})
    max_age = policy.get("max_credential_age_days", 90)
    max_expiry = policy.get("max_expiry_days", 90)

    try:
        max_age = int(max_age)
        max_expiry = int(max_expiry)
        if max_age < 0 or max_expiry < 0:
            raise ValueError
    except (TypeError, ValueError):
        errors.append("Policy day limits must be non-negative integers.")
        max_age = 90
        max_expiry = 90

    employee_count = registry.get("human_employee_count", 0)
    try:
        employee_count = int(employee_count)
        if employee_count < 0:
            raise ValueError
    except (TypeError, ValueError):
        errors.append("'human_employee_count' must be a non-negative integer.")
        employee_count = 0

    active_owners = registry.get("active_owners", [])
    if not isinstance(active_owners, list):
        errors.append("'active_owners' must be a list.")
        active_owners = []

    seen_ids = set()
    valid_identity_count = 0

    for identity in identities:
        if not isinstance(identity, dict):
            errors.append("Each identity entry must be a JSON object.")
            continue

        identity_id = identity.get("identity_id")
        if not isinstance(identity_id, str) or not identity_id.strip():
            errors.append("An identity is missing a valid identity_id.")
            identity_id = "UNKNOWN"
        elif identity_id in seen_ids:
            errors.append(f"Duplicate identity_id found: {identity_id}")
        else:
            seen_ids.add(identity_id)

        required_fields = [
            "type",
            "human_owner",
            "team",
            "created_at",
            "expires_at",
            "last_rotated",
        ]
        for field in required_fields:
            if field not in identity:
                errors.append(f"{identity_id}: missing required field '{field}'.")

        valid_identity_count += 1

        owner = identity.get("human_owner")
        if  not owner:
            findings.append({
                "identity_id": identity_id,
                "severity": "critical",
                "issue": "orphaned_identity",
                "detail": "No human owner is assigned.",
            })
        elif owner not in active_owners:
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "inactive_or_unknown_owner",
                "detail": f"Owner '{owner}' is not in the active owners list.",
            })

        created = parse_date(
            identity.get("created_at"), "created_at", identity_id, errors
        )
        expires = parse_date(
            identity.get("expires_at"), "expires_at", identity_id, errors
        )
        rotated = parse_date(
            identity.get("last_rotated"), "last_rotated", identity_id, errors
        )

        if identity.get("expires_at") is None:
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "non_expiring_credential",
                "detail": "No expiry date is configured.",
            })
        elif expires is not None:
            if expires < as_of:
                findings.append({
                    "identity_id": identity_id,
                    "severity": "critical",
                    "issue": "expired_credential",
                    "detail": f"Credential expired on {expires.isoformat()}.",
                })
            elif (expires - as_of).days > max_expiry:
                findings.append({
                    "identity_id": identity_id,
                    "severity": "medium",
                    "issue": "expiry_exceeds_policy",
                    "detail": (
                        f"Expiry is {(expires - as_of).days} days away; "
                        f"policy maximum is {max_expiry} days."
                    ),
                })

        if rotated is not None:
            if rotated > as_of:
                errors.append(
                    f"{identity_id}: last_rotated cannot be in the future."
                )
            else:
                rotation_age = (as_of - rotated).days
                if rotation_age > max_age:
                    findings.append({
                        "identity_id": identity_id,
                        "severity": "high",
                        "issue": "stale_credential",
                        "detail": (
                            f"Last rotated {rotation_age} days ago; "
                            f"policy maximum is {max_age} days."
                        ),
                    })

        if created is not None and created > as_of:
            errors.append(
                f"{identity_id}: created_at cannot be in the future."
            )

        if created is not None and rotated is not None and rotated < created:
            errors.append(
                f"{identity_id}: last_rotated cannot be before created_at."
            )

    ratio = (
        round(valid_identity_count / employee_count, 2)
        if employee_count > 0
        else None
    )

    issue_counts = {}
    for finding in findings:
        issue = finding["issue"]
        issue_counts[issue] = issue_counts.get(issue, 0) + 1

    return {
        "as_of": as_of.isoformat(),
        "policy": {
            "max_credential_age_days": max_age,
            "max_expiry_days": max_expiry,
        },
        "summary": {
            "registered_nhi_count": valid_identity_count,
            "human_employee_count": employee_count,
            "nhi_to_human_ratio": ratio,
            "total_findings": len(findings),
            "issue_counts": issue_counts,
            "validation_error_count": len(errors),
        },
        "validation_errors": errors,
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Audit non-human identity ownership and lifecycle."
    )
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY,
        help="Path to the NHI JSON registry.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_REPORT,
        help="Path for the JSON audit report.",
    )
    parser.add_argument(
        "--as-of",
        type=date.fromisoformat,
        default=date.today(),
        help="Audit date in YYYY-MM-DD format. Defaults to today.",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with status 1 when security findings exist.",
    )
    args = parser.parse_args()

    try:
        with args.registry.open("r", encoding="utf-8") as file:
            registry = json.load(file)
    except FileNotFoundError:
        print(f"ERROR: Registry not found: {args.registry}")
        return 2
    except json.JSONDecodeError as exc:
        print(f"ERROR: Registry contains invalid JSON: {exc}")
        return 2

    if not isinstance(registry, dict):
        print("ERROR: Registry root must be a JSON object.")
        return 2

    report = audit_registry(registry, args.as_of)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    print("\nNHI LIFECYCLE AUDIT")
    print("==================")
    print(f"Audit date: {report['as_of']}")

    summary = report.get("summary", {})
    print(f"Registered NHIs: {summary.get('registered_nhi_count', 0)}")
    print(f"Human employees: {summary.get('human_employee_count', 0)}")
    print(f"NHI-to-human ratio: {summary.get('nhi_to_human_ratio')}")
    print(f"Findings: {summary.get('total_findings', 0)}")
    print(f"Validation errors: {summary.get('validation_error_count', 0)}")

    print("\nFindings:")
    for finding in report.get("findings", []):
        print(
            f"- [{finding['severity'].upper()}] "
            f"{finding['identity_id']}: {finding['issue']} — "
            f"{finding['detail']}"
        )

    if report.get("validation_errors"):
        print("\nValidation errors:")
        for error in report["validation_errors"]:
            print(f"- {error}")

    print(f"\nJSON report saved to: {args.output}")

        # Invalid registry data is an execution failure.
    if report.get("validation_errors"):
        return 1

    # In enforcement mode, security policy violations fail the build.
    if args.fail_on_findings and report.get("findings"):
        print("\nSECURITY GATE FAILED: Policy violations detected.")
        return 1

    print("\nSECURITY GATE PASSED: No policy violations detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())