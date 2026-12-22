
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import json
import secrets
from threading import RLock


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


@dataclass(frozen=True)
class ToolRequest:
    agent_id: str
    tool_name: str
    action: str
    resource: str = ""


class PolicyEngine:
    """Default-deny runtime authorization gateway."""

    VALID_RISKS = {"low", "high", "critical"}

    def __init__(
        self,
        policy: dict,
        audit_logger=None,
        approval_store=None,
    ):
        self.policy = json.loads(json.dumps(policy))
        self.audit_logger = audit_logger
        self.approval_store = approval_store
        self._approvals = {}
        self._lock = RLock()

        if not isinstance(self.policy.get("agents"), dict):
            raise ValueError("Policy must contain an agents dictionary")

        denied = self.policy.get("denied_actions", [])

        if not isinstance(denied, list):
            raise ValueError("denied_actions must be a list")

    def _log(self, event, request, decision, outcome, actor_id=None):
        """Record security events, including malformed requests."""

        if self.audit_logger is None:
            return

        agent_id = getattr(request, "agent_id", None)
        tool_name = getattr(request, "tool_name", None)
        action = getattr(request, "action", None)
        resource = getattr(request, "resource", "")

        if not isinstance(agent_id, str) or not agent_id.strip():
            agent_id = "unknown"

        if not isinstance(tool_name, str) or not tool_name.strip():
            tool_name = "unknown"

        if not isinstance(action, str) or not action.strip():
            action = "unknown"

        if not isinstance(resource, str):
            resource = ""

        self.audit_logger.record(
            event=event,
            agent_id=agent_id,
            tool_name=tool_name,
            action=action,
            resource=resource,
            decision=decision.value,
            actor_id=actor_id,
            outcome=outcome,
        )

    @staticmethod
    def _valid_request(request):
        return (
            isinstance(request, ToolRequest)
            and all(
                isinstance(value, str) and value.strip()
                for value in (
                    request.agent_id,
                    request.tool_name,
                    request.action,
                )
            )
            and isinstance(request.resource, str)
        )

    def evaluate(self, request: ToolRequest) -> Decision:
        """Evaluate a request without executing it."""

        if not self._valid_request(request):
            return Decision.DENY

        if request.action in self.policy.get("denied_actions", []):
            return Decision.DENY

        agent = self.policy["agents"].get(request.agent_id)

        if not isinstance(agent, dict):
            return Decision.DENY

        tools = agent.get("tools", {})

        if not isinstance(tools, dict):
            return Decision.DENY

        tool = tools.get(request.tool_name)

        if not isinstance(tool, dict):
            return Decision.DENY

        actions = tool.get("actions", {})

        if not isinstance(actions, dict):
            return Decision.DENY

        risk = actions.get(request.action)

        if risk not in self.VALID_RISKS:
            return Decision.DENY

        if risk == "low":
            return Decision.ALLOW

        if risk in {"high", "critical"}:
            return Decision.REQUIRE_APPROVAL

        return Decision.DENY

    @staticmethod
    def _fingerprint(request):
        """Bind approval to the exact original request."""

        payload = json.dumps(
            {
                "agent_id": request.agent_id,
                "tool_name": request.tool_name,
                "action": request.action,
                "resource": request.resource,
            },
            sort_keys=True,
            separators=(",", ":"),
        )

        return sha256(payload.encode("utf-8")).hexdigest()

    def approve(self, request, approver_id: str, approved: bool):
        """Record a human approval decision."""

        if not isinstance(approver_id, str) or not approver_id.strip():
            raise ValueError("A valid human approver is required")

        if not isinstance(approved, bool):
            raise ValueError("Approval decision must be boolean")

        if self.evaluate(request) != Decision.REQUIRE_APPROVAL:
            raise PermissionError(
                "This request is not eligible for human approval"
            )

        if not approved:
            if self.approval_store is not None:
                self.approval_store.record_decision(
                    request,
                    approver_id=approver_id,
                    approved=False,
                )

            self._log(
                "approval_decision",
                request,
                Decision.REQUIRE_APPROVAL,
                "rejected",
                approver_id,
            )

            return None

        token = secrets.token_urlsafe(32)

        if self.approval_store is not None:
            self.approval_store.record_decision(
                request,
                approver_id=approver_id,
                approved=True,
                token=token,
            )
        else:
            fingerprint = self._fingerprint(request)

            with self._lock:
                self._approvals[token] = fingerprint

        self._log(
            "approval_decision",
            request,
            Decision.REQUIRE_APPROVAL,
            "approved",
            approver_id,
        )

        return token

    def execute(self, request, executors, approval_token=None):
        """Authorize, verify approval, and execute a tool."""

        decision = self.evaluate(request)

        if decision == Decision.DENY:
            self._log(
                "authorization",
                request,
                Decision.DENY,
                "blocked",
            )
            raise PermissionError("Action denied by security policy")

        if not isinstance(executors, dict):
            self._log(
                "authorization",
                request,
                decision,
                "invalid_executor_registry",
            )
            raise PermissionError("Invalid executor registry")

        if request.tool_name not in executors:
            self._log(
                "authorization",
                request,
                decision,
                "missing_executor",
            )
            raise PermissionError("No registered executor for this tool")

        executor = executors[request.tool_name]

        if not callable(executor):
            self._log(
                "authorization",
                request,
                decision,
                "invalid_executor",
            )
            raise PermissionError("Tool executor is not callable")

        if decision == Decision.REQUIRE_APPROVAL:

            if not isinstance(approval_token, str):
                self._log(
                    "authorization",
                    request,
                    Decision.REQUIRE_APPROVAL,
                    "approval_required",
                )
                raise PermissionError("Human approval is required")

            if self.approval_store is not None:
                result = self.approval_store.consume_approval(
                    approval_token,
                    request,
                )

                if result == "mismatch":
                    self._log(
                        "authorization",
                        request,
                        Decision.REQUIRE_APPROVAL,
                        "approval_request_mismatch",
                    )
                    raise PermissionError(
                        "Approval does not match this request"
                    )

                if result != "consumed":
                    self._log(
                        "authorization",
                        request,
                        Decision.REQUIRE_APPROVAL,
                        "invalid_or_reused_approval",
                    )
                    raise PermissionError(
                        "Invalid, expired or already-used approval"
                    )

            else:
                fingerprint = self._fingerprint(request)

                with self._lock:
                    stored = self._approvals.get(approval_token)

                    if stored is None:
                        self._log(
                            "authorization",
                            request,
                            Decision.REQUIRE_APPROVAL,
                            "invalid_or_reused_approval",
                        )
                        raise PermissionError(
                            "Invalid, expired or already-used approval"
                        )

                    if not secrets.compare_digest(stored, fingerprint):
                        self._log(
                            "authorization",
                            request,
                            Decision.REQUIRE_APPROVAL,
                            "approval_request_mismatch",
                        )
                        raise PermissionError(
                            "Approval does not match this request"
                        )

                    del self._approvals[approval_token]

        elif approval_token is not None:
            self._log(
                "authorization",
                request,
                Decision.ALLOW,
                "unexpected_approval_token",
            )
            raise PermissionError(
                "Unexpected approval token for low-risk action"
            )

        self._log(
            "authorization",
            request,
            Decision.ALLOW,
            "executed",
        )

        return executor(request)
