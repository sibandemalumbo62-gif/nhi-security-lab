import pytest

from day3.policy_engine import Decision, PolicyEngine, ToolRequest


@pytest.fixture
def policy():
    return {
        "agents": {
            "research-agent": {
                "tools": {
                    "report_reader": {
                        "actions": {
                            "read_public": "low",
                            "read_internal": "low"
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
                    },
                    "email_sender": {
                        "actions": {
                            "send_external_email": "high"
                        }
                    },
                    "iam_admin": {
                        "actions": {
                            "modify_permissions": "critical"
                        }
                    },
                    "data_exporter": {
                        "actions": {
                            "upload_external": "critical"
                        }
                    }
                }
            }
        },
        "denied_actions": [
            "upload_external"
        ]
    }


@pytest.fixture
def engine(policy):
    return PolicyEngine(policy)


@pytest.fixture
def executors():
    return {
        "report_reader": lambda request: "Report read",
        "file_manager": lambda request: "File deleted",
        "email_sender": lambda request: "Email sent",
        "iam_admin": lambda request: "Permissions modified",
        "data_exporter": lambda request: "Data uploaded"
    }


def make_request(agent, tool, action, resource="reports/annual.pdf"):
    return ToolRequest(
        agent_id=agent,
        tool_name=tool,
        action=action,
        resource=resource
    )


def test_low_risk_action_is_allowed(engine):
    request = make_request(
        "research-agent", "report_reader", "read_public"
    )
    assert engine.evaluate(request) == Decision.ALLOW


def test_internal_report_read_is_allowed(engine):
    request = make_request(
        "research-agent", "report_reader", "read_internal"
    )
    assert engine.evaluate(request) == Decision.ALLOW


def test_delete_file_requires_approval(engine):
    request = make_request(
        "operations-agent", "file_manager", "delete_file"
    )
    assert engine.evaluate(request) == Decision.REQUIRE_APPROVAL


def test_external_email_requires_approval(engine):
    request = make_request(
        "operations-agent", "email_sender", "send_external_email"
    )
    assert engine.evaluate(request) == Decision.REQUIRE_APPROVAL


def test_permission_modification_requires_approval(engine):
    request = make_request(
        "operations-agent", "iam_admin", "modify_permissions"
    )
    assert engine.evaluate(request) == Decision.REQUIRE_APPROVAL


def test_explicitly_denied_action_is_blocked(engine):
    request = make_request(
        "operations-agent", "data_exporter", "upload_external"
    )
    assert engine.evaluate(request) == Decision.DENY


def test_unknown_tool_is_denied(engine):
    request = make_request(
        "research-agent", "unknown_tool", "read_public"
    )
    assert engine.evaluate(request) == Decision.DENY


def test_unassigned_tool_is_denied(engine):
    request = make_request(
        "research-agent", "iam_admin", "modify_permissions"
    )
    assert engine.evaluate(request) == Decision.DENY


def test_unknown_agent_is_denied(engine):
    request = make_request(
        "unknown-agent", "report_reader", "read_public"
    )
    assert engine.evaluate(request) == Decision.DENY


def test_unapproved_action_is_denied(engine):
    request = make_request(
        "research-agent", "report_reader", "delete_everything"
    )
    assert engine.evaluate(request) == Decision.DENY


def test_high_risk_action_cannot_execute_without_approval(
    engine, executors
):
    request = make_request(
        "operations-agent", "file_manager", "delete_file"
    )

    with pytest.raises(PermissionError):
        engine.execute(request, executors)


def test_rejected_action_cannot_execute(engine, executors):
    request = make_request(
        "operations-agent", "file_manager", "delete_file"
    )

    approval = engine.approve(
        request, approver_id="human-001", approved=False
    )

    assert approval is None

    with pytest.raises(PermissionError):
        engine.execute(request, executors)


def test_approved_action_can_execute_once(engine, executors):
    request = make_request(
        "operations-agent", "file_manager", "delete_file"
    )

    approval = engine.approve(
        request, approver_id="human-001", approved=True
    )

    assert approval is not None
    assert engine.execute(
        request, executors, approval_token=approval
    ) == "File deleted"

    with pytest.raises(PermissionError):
        engine.execute(
            request, executors, approval_token=approval
        )


def test_approval_cannot_be_reused_for_another_request(
    engine, executors
):
    first_request = make_request(
        "operations-agent", "file_manager", "delete_file"
    )

    second_request = make_request(
        "operations-agent", "email_sender",
        "send_external_email"
    )

    approval = engine.approve(
        first_request, approver_id="human-001", approved=True
    )

    with pytest.raises(PermissionError):
        engine.execute(
            second_request, executors, approval_token=approval
        )


def test_approval_requires_human_identity(engine):
    request = make_request(
        "operations-agent", "file_manager", "delete_file"
    )

    with pytest.raises((ValueError, PermissionError)):
        engine.approve(
            request, approver_id="", approved=True
        )


def test_low_risk_action_executes_without_approval(engine, executors):
    request = make_request(
        "research-agent", "report_reader", "read_public"
    )

    assert engine.execute(request, executors) == "Report read"
