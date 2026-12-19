
import json
import pytest

from day3.audit import AuditLogger
from day3.policy_engine import PolicyEngine, ToolRequest


@pytest.fixture
def policy():
    return {
        "agents": {
            "research-agent": {
                "tools": {
                    "report_reader": {
                        "actions": {
                            "read_public": "low"
                        }
                    }
                }
            },
            "operations-agent": {
                "tools": {
                    "file_manager": {
                        "actions": {
                            "delete_file": "high"
                        }
                    }
                }
            }
        },
        "denied_actions": ["upload_external"]
    }


def read_events(log_file):
    return [
        json.loads(line)
        for line in log_file.read_text(encoding="utf-8").splitlines()
    ]


def make_delete_request():
    return ToolRequest(
        "operations-agent",
        "file_manager",
        "delete_file",
        "reports/old.pdf",
    )


def test_allowed_execution_is_automatically_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file)
    engine = PolicyEngine(policy, audit_logger=logger)

    request = ToolRequest(
        "research-agent",
        "report_reader",
        "read_public",
        "reports/public.pdf",
    )

    result = engine.execute(
        request,
        {"report_reader": lambda request: "Report read"},
    )

    assert result == "Report read"

    events = read_events(log_file)

    assert len(events) == 1
    assert events[0]["decision"] == "ALLOW"
    assert events[0]["outcome"] == "executed"


def test_denied_execution_is_automatically_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file)
    engine = PolicyEngine(policy, audit_logger=logger)

    request = ToolRequest(
        "research-agent",
        "report_reader",
        "upload_external",
        "external-server",
    )

    with pytest.raises(PermissionError):
        engine.execute(
            request,
            {"report_reader": lambda request: "Should not execute"},
        )

    events = read_events(log_file)

    assert len(events) == 1
    assert events[0]["decision"] == "DENY"
    assert events[0]["outcome"] == "blocked"


def test_approval_requirement_is_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file)
    engine = PolicyEngine(policy, audit_logger=logger)

    request = make_delete_request()

    with pytest.raises(PermissionError):
        engine.execute(
            request,
            {"file_manager": lambda request: "File deleted"},
        )

    events = read_events(log_file)

    assert len(events) == 1
    assert events[0]["decision"] == "REQUIRE_APPROVAL"
    assert events[0]["outcome"] == "approval_required"


def test_human_approval_is_automatically_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file)
    engine = PolicyEngine(policy, audit_logger=logger)

    request = make_delete_request()

    token = engine.approve(
        request,
        approver_id="human-001",
        approved=True,
    )

    events = read_events(log_file)

    assert token is not None
    assert len(events) == 1
    assert events[0]["event"] == "approval_decision"
    assert events[0]["actor_id"] == "human-001"
    assert events[0]["outcome"] == "approved"


def test_invalid_approval_token_is_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    engine = PolicyEngine(policy, audit_logger=AuditLogger(log_file))

    with pytest.raises(PermissionError):
        engine.execute(
            make_delete_request(),
            {"file_manager": lambda request: "File deleted"},
            approval_token="fake-token",
        )

    events = read_events(log_file)

    assert events[-1]["outcome"] == "invalid_or_reused_approval"


def test_reused_approval_token_is_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    engine = PolicyEngine(policy, audit_logger=AuditLogger(log_file))

    request = make_delete_request()
    executors = {"file_manager": lambda request: "File deleted"}

    token = engine.approve(
        request,
        approver_id="human-001",
        approved=True,
    )

    engine.execute(request, executors, approval_token=token)

    with pytest.raises(PermissionError):
        engine.execute(request, executors, approval_token=token)

    events = read_events(log_file)

    assert events[-1]["outcome"] == "invalid_or_reused_approval"


def test_approval_for_different_request_is_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    engine = PolicyEngine(policy, audit_logger=AuditLogger(log_file))

    original_request = make_delete_request()

    token = engine.approve(
        original_request,
        approver_id="human-001",
        approved=True,
    )

    different_request = ToolRequest(
        "operations-agent",
        "file_manager",
        "delete_file",
        "reports/another-file.pdf",
    )

    with pytest.raises(PermissionError):
        engine.execute(
            different_request,
            {"file_manager": lambda request: "File deleted"},
            approval_token=token,
        )

    events = read_events(log_file)

    assert events[-1]["outcome"] == "approval_request_mismatch"


def test_missing_executor_is_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    engine = PolicyEngine(policy, audit_logger=AuditLogger(log_file))

    with pytest.raises(PermissionError):
        engine.execute(
            ToolRequest(
                "research-agent",
                "report_reader",
                "read_public",
                "reports/public.pdf",
            ),
            {},
        )

    events = read_events(log_file)

    assert events[-1]["outcome"] == "missing_executor"


def test_non_callable_executor_is_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    engine = PolicyEngine(policy, audit_logger=AuditLogger(log_file))

    request = ToolRequest(
        "research-agent",
        "report_reader",
        "read_public",
        "reports/public.pdf",
    )

    with pytest.raises(PermissionError):
        engine.execute(request, {"report_reader": "not-a-function"})

    events = read_events(log_file)

    assert events[-1]["outcome"] == "invalid_executor"


def test_unexpected_approval_token_is_logged(tmp_path, policy):
    log_file = tmp_path / "audit.jsonl"
    engine = PolicyEngine(policy, audit_logger=AuditLogger(log_file))

    request = ToolRequest(
        "research-agent",
        "report_reader",
        "read_public",
        "reports/public.pdf",
    )

    with pytest.raises(PermissionError):
        engine.execute(
            request,
            {"report_reader": lambda request: "Report read"},
            approval_token="unexpected-token",
        )

    events = read_events(log_file)

    assert events[-1]["outcome"] == "unexpected_approval_token"
