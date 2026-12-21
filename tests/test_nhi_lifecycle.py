from copy import deepcopy
from datetime import date

from scripts.audit_nhi_lifecycle import audit_registry


AS_OF = date(2026, 12, 21)


def make_registry(identity=None):
    """Create a small, controlled test registry."""
    if identity is None:
        identity = {
            "identity_id": "TEST-001",
            "name": "Test Service Account",
            "type": "service_account",
            "human_owner": "alice@example.test",
            "team": "Security",
            "created_at": "2026-10-01",
            "expires_at": "2027-01-15",
            "last_rotated": "2026-11-20",
        }

    return {
        "policy": {
            "max_credential_age_days": 90,
            "max_expiry_days": 90,
        },
        "human_employee_count": 5,
        "active_owners": [
            "alice@example.test",
            "bob@example.test",
        ],
        "identities": [deepcopy(identity)],
    }


def issue_names(report):
    return {finding["issue"] for finding in report["findings"]}


def test_missing_human_owner_is_flagged():
    registry = make_registry()
    registry["identities"][0]["human_owner"] = None

    report = audit_registry(registry, AS_OF)

    assert "orphaned_identity" in issue_names(report)


def test_inactive_owner_is_flagged():
    registry = make_registry()
    registry["identities"][0]["human_owner"] = "former@example.test"

    report = audit_registry(registry, AS_OF)

    assert "inactive_or_unknown_owner" in issue_names(report)


def test_missing_expiry_is_flagged():
    registry = make_registry()
    registry["identities"][0]["expires_at"] = None

    report = audit_registry(registry, AS_OF)

    assert "non_expiring_credential" in issue_names(report)


def test_expired_credential_is_flagged():
    registry = make_registry()
    registry["identities"][0]["expires_at"] = "2026-12-01"

    report = audit_registry(registry, AS_OF)

    assert "expired_credential" in issue_names(report)


def test_expiry_beyond_policy_is_flagged():
    registry = make_registry()
    registry["identities"][0]["expires_at"] = "2027-04-01"

    report = audit_registry(registry, AS_OF)

    assert "expiry_exceeds_policy" in issue_names(report)


def test_stale_credential_is_flagged():
    registry = make_registry()
    registry["identities"][0]["last_rotated"] = "2026-08-01"

    report = audit_registry(registry, AS_OF)

    assert "stale_credential" in issue_names(report)


def test_recently_rotated_credential_passes():
    registry = make_registry()
    registry["identities"][0]["last_rotated"] = "2026-11-20"

    report = audit_registry(registry, AS_OF)

    assert "stale_credential" not in issue_names(report)


def test_duplicate_identity_ids_are_validation_errors():
    registry = make_registry()
    registry["identities"].append(
        deepcopy(registry["identities"][0])
    )

    report = audit_registry(registry, AS_OF)

    assert any(
        "Duplicate identity_id" in error
        for error in report["validation_errors"]
    )


def test_invalid_date_is_a_validation_error():
    registry = make_registry()
    registry["identities"][0]["created_at"] = "not-a-date"

    report = audit_registry(registry, AS_OF)

    assert any(
        "created_at" in error
        for error in report["validation_errors"]
    )


def test_nhi_to_human_ratio_is_calculated():
    registry = make_registry()
    registry["identities"].append({
        "identity_id": "TEST-002",
        "name": "Second Service Account",
        "type": "service_account",
        "human_owner": "bob@example.test",
        "team": "Security",
        "created_at": "2026-10-01",
        "expires_at": "2027-01-15",
        "last_rotated": "2026-11-20",
    })

    report = audit_registry(registry, AS_OF)

    assert report["summary"]["registered_nhi_count"] == 2
    assert report["summary"]["human_employee_count"] == 5
    assert report["summary"]["nhi_to_human_ratio"] == 0.4
