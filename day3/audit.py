from datetime import datetime, timezone
import json
from pathlib import Path
from threading import Lock


class AuditLogger:
    """Record security events in an append-only JSON Lines file."""

    def __init__(self, log_file):
        self.log_file = Path(log_file)
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()

    def record(
        self,
        event: str,
        agent_id: str,
        tool_name: str,
        action: str,
        resource: str = "",
        decision: str = "DENY",
        actor_id: str | None = None,
        outcome: str = "unspecified",
    ):
        """Write one structured security event."""

        required_fields = {
            "event": event,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "action": action,
            "decision": decision,
            "outcome": outcome,
        }

        for field_name, value in required_fields.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"{field_name} must be a non-empty string"
                )

        if not isinstance(resource, str):
            raise ValueError("resource must be a string")

        if actor_id is not None and not isinstance(actor_id, str):
            raise ValueError("actor_id must be a string or None")

        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "action": action,
            "resource": resource,
            "decision": decision,
            "actor_id": actor_id,
            "outcome": outcome,
        }

        line = json.dumps(record, sort_keys=True)

        with self._lock:
            with self.log_file.open("a", encoding="utf-8") as file:
                file.write(line + "\n")