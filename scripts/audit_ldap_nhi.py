
#!/usr/bin/env python3
"""Audit NHI ownership and credential lifecycle metadata from local OpenLDAP."""

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "inventory" / "ldap_nhi_export.json"
OUTPUT = ROOT / "reports" / "ldap_nhi_audit_report.json"


def parse_timestamp(value):
    """Parse an ISO 8601 timestamp and return a timezone-aware datetime."""
    if not isinstance(value, str) or not value.strip():
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def audit(data, as_of=None):
    """Audit identity ownership, expiry and credential rotation."""
    findings = []
    seen_ids = set()
    identities = data.get("identities", [])

    if as_of is None:
        as_of = datetime.now(timezone.utc)
    elif as_of.tzinfo is None:
        raise ValueError("as_of must include timezone information")
    else:
        as_of = as_of.astimezone(timezone.utc)

    if not isinstance(identities, list):
        return {
            "validation_errors": ["identities must be a list"],
            "findings": [],
        }

    lifecycle_assessed = 0
    lifecycle_not_assessed = 0

    for identity in identities:
        if not isinstance(identity, dict):
            findings.append({
                "severity": "high",
                "issue": "invalid_identity_record",
                "detail": "Identity record is not a JSON object.",
            })
            continue

        identity_id = identity.get("identity_id") or "UNKNOWN"

        # Identity ID checks
        if identity_id == "UNKNOWN":
            findings.append({
                "identity_id": identity_id,
                "severity": "critical",
                "issue": "missing_identity_id",
                "detail": "Identity has no ID.",
            })
        elif identity_id in seen_ids:
            findings.append({
                "identity_id": identity_id,
                "severity": "critical",
                "issue": "duplicate_identity_id",
                "detail": "Identity ID appears more than once.",
            })
        else:
            seen_ids.add(identity_id)

        # Identity type check
        if not identity.get("type"):
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "missing_identity_type",
                "detail": "Identity type is not defined.",
            })

        # Human owner checks
        if not identity.get("owner_dn"):
            findings.append({
                "identity_id": identity_id,
                "severity": "critical",
                "issue": "missing_owner",
                "detail": "No human owner reference is configured.",
            })
        elif identity.get("owner_resolved") is not True:
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "unresolved_owner",
                "detail": "The configured owner DN did not resolve in LDAP.",
            })

        # Credential lifecycle checks
        expiry_value = identity.get("credential_expires_at")
        rotation_value = identity.get("last_rotated_at")
        interval_value = identity.get("rotation_interval_days")
        status_value = identity.get("credential_status")

        lifecycle_fields = [
            expiry_value,
            rotation_value,
            interval_value,
            status_value,
        ]

        if all(value in (None, "") for value in lifecycle_fields):
            lifecycle_not_assessed += 1
            continue

        expiry_date = parse_timestamp(expiry_value)
        rotation_date = parse_timestamp(rotation_value)

        lifecycle_valid = True

        if expiry_date is None:
            lifecycle_valid = False
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "invalid_or_missing_expiry_date",
                "detail": "Credential expiry must be a valid timezone-aware ISO 8601 timestamp.",
            })
        elif expiry_date <= as_of:
            findings.append({
                "identity_id": identity_id,
                "severity": "critical",
                "issue": "credential_expired",
                "detail": f"Credential expired at {expiry_date.isoformat()}.",
            })

        if rotation_date is None:
            lifecycle_valid = False
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "invalid_or_missing_rotation_date",
                "detail": "Last rotation must be a valid timezone-aware ISO 8601 timestamp.",
            })
        elif rotation_date > as_of:
            lifecycle_valid = False
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "rotation_date_in_future",
                "detail": "Last rotation date cannot be in the future.",
            })

        try:
            interval_days = int(interval_value)
            if isinstance(interval_value, bool) or interval_days <= 0:
                raise ValueError
        except (TypeError, ValueError):
            interval_days = None
            lifecycle_valid = False
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "invalid_rotation_interval",
                "detail": "Rotation interval must be a positive whole number of days.",
            })

        if not isinstance(status_value, str) or status_value.lower() not in {
            "active", "inactive", "revoked"
        }:
            lifecycle_valid = False
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "invalid_credential_status",
                "detail": "Credential status must be active, inactive or revoked.",
            })
        elif status_value.lower() == "revoked":
            findings.append({
                "identity_id": identity_id,
                "severity": "high",
                "issue": "credential_revoked",
                "detail": "Credential is recorded as revoked.",
            })
        elif status_value.lower() == "inactive":
            findings.append({
                "identity_id": identity_id,
                "severity": "medium",
                "issue": "credential_inactive",
                "detail": "Credential is recorded as inactive.",
            })

        if rotation_date is not None and interval_days is not None:
            next_rotation = rotation_date + timedelta(days=interval_days)

            if next_rotation <= as_of:
                findings.append({
                    "identity_id": identity_id,
                    "severity": "high",
                    "issue": "credential_rotation_overdue",
                    "detail": (
                        f"Rotation was due by {next_rotation.isoformat()}."
                    ),
                })

        if lifecycle_valid:
            lifecycle_assessed += 1

    return {
        "validation_errors": [],
        "summary": {
            "identities_audited": len(identities),
            "total_findings": len(findings),
            "resolved_owner_count": sum(
                1 for item in identities
                if isinstance(item, dict)
                and item.get("owner_resolved") is True
            ),
            "lifecycle_assessed": lifecycle_assessed,
            "lifecycle_not_assessed": lifecycle_not_assessed,
        },
        "credential_lifecycle": {
            "status": (
                "assessed" if lifecycle_assessed > 0
                else "not_assessed"
            ),
            "assessment_date": as_of.isoformat(),
            "identities_assessed": lifecycle_assessed,
            "identities_not_assessed": lifecycle_not_assessed,
        },
        "findings": findings,
    }


def main():
    try:
        with INPUT.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Could not read LDAP export: {exc}")
        return 2

    report = audit(data)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    summary = report.get("summary", {})

    print("LDAP IDENTITY AUDIT")
    print("===================")
    print(f"Identities audited: {summary.get('identities_audited', 0)}")
    print(f"Owners resolved: {summary.get('resolved_owner_count', 0)}")
    print(f"Findings: {summary.get('total_findings', 0)}")
    print(f"Lifecycle assessed: {summary.get('lifecycle_assessed', 0)}")
    print(f"Lifecycle not assessed: {summary.get('lifecycle_not_assessed', 0)}")
    print(f"Report saved to: {OUTPUT}")

    for finding in report.get("findings", []):
        print(
            f"- [{finding['severity'].upper()}] "
            f"{finding.get('identity_id', 'UNKNOWN')}: "
            f"{finding['issue']}"
        )

    return 1 if report.get("findings") else 0


if __name__ == "__main__":
    sys.exit(main())
