from day5 import (
    ActionRequest,
    ContainmentGateway,
    DecisionStatus,
    GatewayConfig,
    Policy,
)


def make_gateway(**config_overrides):
    policy = Policy()
    policy.grant("agent-a", "read", "config")
    policy.grant("agent-a", "send", "external")
    policy.grant("agent-a", "read", "reports")
    policy.grant("agent-b", "read", "config")
    config = GatewayConfig(**config_overrides)
    return ContainmentGateway(policy, config, clock=lambda: 100.0)


def test_explicitly_permitted_action_is_allowed():
    gateway = make_gateway()
    result = gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 100.0))
    assert result.status is DecisionStatus.ALLOWED


def test_unlisted_action_is_denied_by_default():
    gateway = make_gateway()
    result = gateway.evaluate(ActionRequest("agent-a", "delete", "database", "internal", 100.0))
    assert result.status is DecisionStatus.DENIED
    assert result.reason == "not_explicitly_permitted"


def test_velocity_threshold_trips_breaker():
    gateway = make_gateway(velocity_limit=2, velocity_window_seconds=10)
    gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 100.0))
    gateway.evaluate(ActionRequest("agent-a", "read", "reports", "internal", 101.0))
    result = gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 102.0))
    assert result.status is DecisionStatus.FLAGGED
    assert "action_velocity_threshold_exceeded" in result.reason
    assert result.circuit_open


def test_internal_to_external_sequence_trips_breaker():
    gateway = make_gateway()
    gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 100.0))
    result = gateway.evaluate(ActionRequest("agent-a", "send", "external", "external", 101.0))
    assert result.status is DecisionStatus.FLAGGED
    assert "rapid_internal_to_external_scope_change" in result.reason


def test_breaker_blocks_follow_up_action():
    gateway = make_gateway()
    gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 100.0))
    gateway.evaluate(ActionRequest("agent-a", "send", "external", "external", 101.0))
    result = gateway.evaluate(ActionRequest("agent-a", "read", "reports", "internal", 102.0))
    assert result.status is DecisionStatus.BLOCKED
    assert result.reason == "circuit_breaker_open"


def test_trip_creates_pending_human_review():
    gateway = make_gateway()
    gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 100.0))
    result = gateway.evaluate(ActionRequest("agent-a", "send", "external", "external", 101.0))
    assert result.review_id is not None
    assert gateway.review_requests[0]["status"] == "pending"
    assert gateway.review_requests[0]["review_id"] == result.review_id


def test_audit_events_capture_decisions_and_trip():
    gateway = make_gateway()
    gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 100.0))
    gateway.evaluate(ActionRequest("agent-a", "send", "external", "external", 101.0))
    types = [event["event_type"] for event in gateway.audit_events]
    assert "action_decision" in types
    assert "circuit_breaker_tripped" in types
    assert "human_review_requested" in types


def test_breaker_resets_after_cooldown():
    gateway = make_gateway(breaker_cooldown_seconds=5)
    gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 100.0))
    gateway.evaluate(ActionRequest("agent-a", "send", "external", "external", 101.0))
    result = gateway.evaluate(ActionRequest("agent-a", "read", "reports", "internal", 107.0))
    assert result.status is DecisionStatus.ALLOWED
    assert not result.circuit_open


def test_one_identity_does_not_trip_another_identity():
    gateway = make_gateway()
    gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 100.0))
    gateway.evaluate(ActionRequest("agent-a", "send", "external", "external", 101.0))
    result = gateway.evaluate(ActionRequest("agent-b", "read", "config", "internal", 102.0))
    assert result.status is DecisionStatus.ALLOWED


def test_unknown_identity_is_denied():
    gateway = make_gateway()
    result = gateway.evaluate(ActionRequest("unknown-agent", "read", "config", "internal", 100.0))
    assert result.status is DecisionStatus.DENIED


def test_history_expires_outside_velocity_window():
    gateway = make_gateway(velocity_limit=1, velocity_window_seconds=5)
    gateway.evaluate(ActionRequest("agent-a", "read", "config", "internal", 100.0))
    result = gateway.evaluate(ActionRequest("agent-a", "read", "reports", "internal", 106.0))
    assert result.status is DecisionStatus.ALLOWED
