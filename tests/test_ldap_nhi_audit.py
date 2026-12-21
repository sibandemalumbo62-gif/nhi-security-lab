
import importlib.util
from datetime import datetime, timezone
from pathlib import Path

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "audit_ldap_nhi.py"
)

spec = importlib.util.spec_from_file_location("audit_ldap_nhi", SCRIPT)
audit_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit_module)

audit = audit_module.audit

AS_OF = datetime(2026, 12, 21, tzinfo=timezone.utc)


def make_identity(identity_id="svc-test", owner_resolved=True):
    return {
        "identity_id": identity_id,
        "name": "Test Service",
        "type": "service",
        "owner_dn": "uid=emp100,ou=people,dc=corp,dc=test",
        "owner_resolved": owner_resolved,
    }


def make_lifecycle_identity(identity_id="svc-test"):
    identity = make_identity(identity_id)
    identity.update({
        "credential_expires_at": "2027-03-21T00:00:00Z",
        "last_rotated_at": "2026-12-01T00:00:00Z",
        "rotation_interval_days": "90",
        "credential_status": "active",
    })
    return identity


# Original identity and ownership tests

def test_valid_identity_with_resolved_owner_passes():
    report = audit({"identities": [make_identity()]})

    assert report["findings"] == []
    assert report["summary"]["resolved_owner_count"] == 1


def test_unresolved_owner_is_flagged():
    report = audit({
        "identities": [make_identity(owner_resolved=False)]
    })

    assert any(
        item["issue"] == "unresolved_owner"
        for item in report["findings"]
    )


def test_missing_owner_is_flagged():
    identity = make_identity()
    identity["owner_dn"] = None

    report = audit({"identities": [identity]})

    assert any(
        item["issue"] == "missing_owner"
        for item in report["findings"]
    )


def test_duplicate_identity_ids_are_flagged():
    report = audit({
        "identities": [
            make_identity("svc-duplicate"),
            make_identity("svc-duplicate"),
        ]
    })

    assert any(
        item["issue"] == "duplicate_identity_id"
        for item in report["findings"]
    )


def test_invalid_identity_record_is_flagged():
    report = audit({"identities": ["not-an-object"]})

    assert any(
        item["issue"] == "invalid_identity_record"
        for item in report["findings"]
    )


def test_non_list_identities_returns_validation_error():
    report = audit({"identities": "not-a-list"})

    assert report["validation_errors"] == [
        "identities must be a list"
    ]


# New credential lifecycle tests

def test_healthy_credential_lifecycle_passes():
    report = audit(
        {"identities": [make_lifecycle_identity()]},
        as_of=AS_OF,
    )

    lifecycle_issues = {
        "credential_expired",
        "credential_rotation_overdue",
    }

    assert not any(
        item["issue"] in lifecycle_issues
        for item in report["findings"]
    )
    assert report["summary"]["lifecycle_assessed"] == 1


def test_expired_credential_is_flagged():
    identity = make_lifecycle_identity()
    identity["credential_expires_at"] = "2026-11-01T00:00:00Z"

    report = audit({"identities": [identity]}, as_of=AS_OF)

    assert any(
        item["issue"] == "credential_expired"
        for item in report["findings"]
    )


def test_overdue_credential_rotation_is_flagged():
    identity = make_lifecycle_identity()
    identity["last_rotated_at"] = "2026-08-01T00:00:00Z"

    report = audit({"identities": [identity]}, as_of=AS_OF)

    assert any(
        item["issue"] == "credential_rotation_overdue"
        for item in report["findings"]
    )


def test_missing_lifecycle_metadata_is_not_assessed():
    report = audit(
        {"identities": [make_identity()]},
        as_of=AS_OF,
    )

    assert report["summary"]["lifecycle_not_assessed"] == 1
    assert report["summary"]["lifecycle_assessed"] == 0


def test_invalid_rotation_interval_is_flagged():
    identity = make_lifecycle_identity()
    identity["rotation_interval_days"] = "zero"

    report = audit({"identities": [identity]}, as_of=AS_OF)

    assert any(
        item["issue"] == "invalid_rotation_interval"
        for item in report["findings"]
    )
