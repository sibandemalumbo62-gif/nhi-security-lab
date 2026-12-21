"""Runtime action checks, behaviour detection, circuit breaker, and audit events."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict
from datetime import datetime, timezone
import json
import time
import uuid
from pathlib import Path
from typing import Callable, Optional

from .models import ActionRequest, Decision, DecisionStatus, GatewayConfig
from .policy import Policy


class ContainmentGateway:
    def __init__(
        self,
        policy: Policy,
        config: Optional[GatewayConfig] = None,
        clock: Callable[[], float] = time.time,
        audit_path: Optional[str | Path] = None,
    ) -> None:
        self.policy = policy
        self.config = config or GatewayConfig()
        self.clock = clock
        self.audit_path = Path(audit_path) if audit_path else None
        self.history: dict[str, deque[tuple[float, str, str]]] = defaultdict(deque)
        self.breakers: dict[str, float] = {}
        self.review_requests: list[dict] = []
        self.audit_events: list[dict] = []

    def evaluate(self, request: ActionRequest) -> Decision:
        now = request.timestamp if request.timestamp is not None else self.clock()
        identity = request.identity

        # A tripped breaker blocks all further requests until its cooldown expires.
        until = self.breakers.get(identity)
        if until is not None:
            if now < until:
                return self._record(Decision(
                    DecisionStatus.BLOCKED, identity, request.action, request.resource,
                    "circuit_breaker_open", True
                ), now)
            del self.breakers[identity]
            self._audit("circuit_breaker_reset", identity, now, {"reason": "cooldown_elapsed"})

        # Default deny: no exact identity/action/resource grant, no access.
        if not self.policy.allows(identity, request.action, request.resource):
            return self._record(Decision(
                DecisionStatus.DENIED, identity, request.action, request.resource,
                "not_explicitly_permitted"
            ), now)

        events = self.history[identity]
        cutoff = now - self.config.velocity_window_seconds
        while events and events[0][0] < cutoff:
            events.popleft()

        # Evaluate the current action with recent permitted actions.
        recent = list(events)
        velocity_exceeded = len(recent) + 1 > self.config.velocity_limit
        prior_sensitive_internal = any(
            action in self.config.sensitive_actions and scope == "internal"
            for _, action, scope in recent
        )
        cross_scope_sequence = (
            prior_sensitive_internal and request.scope in self.config.external_scopes
        )

        if velocity_exceeded or cross_scope_sequence:
            reasons = []
            if velocity_exceeded:
                reasons.append("action_velocity_threshold_exceeded")
            if cross_scope_sequence:
                reasons.append("rapid_internal_to_external_scope_change")
            reason = ",".join(reasons)
            self._trip(identity, now, reason)
            review_id = self._create_review(identity, request, reason) if self.config.trigger_review_on_trip else None
            return self._record(Decision(
                DecisionStatus.FLAGGED, identity, request.action, request.resource,
                reason, True, review_id
            ), now)

        events.append((now, request.action, request.scope))
        return self._record(Decision(
            DecisionStatus.ALLOWED, identity, request.action, request.resource,
            "explicit_policy_and_behaviour_checks_passed"
        ), now)

    def _trip(self, identity: str, now: float, reason: str) -> None:
        self.breakers[identity] = now + self.config.breaker_cooldown_seconds
        self._audit("circuit_breaker_tripped", identity, now, {
            "reason": reason,
            "cooldown_seconds": self.config.breaker_cooldown_seconds,
        })

    def _create_review(self, identity: str, request: ActionRequest, reason: str) -> str:
        review_id = str(uuid.uuid4())
        item = {
            "review_id": review_id,
            "identity": identity,
            "action": request.action,
            "resource": request.resource,
            "reason": reason,
            "status": "pending",
        }
        self.review_requests.append(item)
        self._audit("human_review_requested", identity, self._now_for(request), item)
        return review_id

    def _record(self, decision: Decision, now: float) -> Decision:
        self._audit("action_decision", decision.identity, now, {
            "action": decision.action,
            "resource": decision.resource,
            "status": decision.status.value,
            "reason": decision.reason,
            "circuit_open": decision.circuit_open,
            "review_id": decision.review_id,
        })
        return decision

    def _now_for(self, request: ActionRequest) -> float:
        return request.timestamp if request.timestamp is not None else self.clock()

    def _audit(self, event_type: str, identity: str, timestamp: float, details: dict) -> None:
        event = {
            "timestamp": datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat(),
            "event_type": event_type,
            "identity": identity,
            "details": details,
        }
        self.audit_events.append(event)
        if self.audit_path:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, sort_keys=True) + "\n")
