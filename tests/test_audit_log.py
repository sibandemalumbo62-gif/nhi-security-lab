import json

from day3.audit import AuditLogger


def test_audit_event_is_written_to_file(tmp_path):
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file)

    logger.record(
        event="tool_execution",
        agent_id="research-agent",
        tool_name="report_reader",
        action="read_public",
        resource="reports/annual.pdf",
        decision="ALLOW",
        actor_id="research-agent",
    )

    entries = log_file.read_text(encoding="utf-8").splitlines()

    assert len(entries) == 1

    event = json.loads(entries[0])

    assert event["event"] == "tool_execution"
    assert event["agent_id"] == "research-agent"
    assert event["tool_name"] == "report_reader"
    assert event["action"] == "read_public"
    assert event["decision"] == "ALLOW"


def test_audit_logger_appends_events(tmp_path):
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file)

    logger.record(
        event="authorization",
        agent_id="research-agent",
        tool_name="report_reader",
        action="read_public",
        resource="reports/public.pdf",
        decision="ALLOW",
    )

    logger.record(
        event="authorization",
        agent_id="unknown-agent",
        tool_name="unknown-tool",
        action="unknown-action",
        resource="",
        decision="DENY",
    )

    entries = log_file.read_text(encoding="utf-8").splitlines()

    assert len(entries) == 2
    assert json.loads(entries[0])["decision"] == "ALLOW"
    assert json.loads(entries[1])["decision"] == "DENY"


def test_audit_event_includes_timestamp(tmp_path):
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file)

    logger.record(
        event="authorization",
        agent_id="research-agent",
        tool_name="report_reader",
        action="read_public",
        resource="reports/public.pdf",
        decision="ALLOW",
    )

    event = json.loads(
        log_file.read_text(encoding="utf-8").splitlines()[0]
    )

    assert "timestamp" in event
    assert event["timestamp"]