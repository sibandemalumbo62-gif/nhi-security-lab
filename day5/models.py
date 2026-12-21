"""Small data models for the Day 5 containment demonstration."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class DecisionStatus(str, Enum):
    ALLOWED = "allowed"
    DENIED = "denied"
    BLOCKED = "blocked"
    FLAGGED = "flagged"


@dataclass(frozen=True)
class ActionRequest:
    identity: str
    action: str
    resource: str
    scope: str = "internal"
    timestamp: Optional[float] = None


@dataclass(frozen=True)
class Decision:
    status: DecisionStatus
    identity: str
    action: str
    resource: str
    reason: str
    circuit_open: bool = False
    review_id: Optional[str] = None


@dataclass
class GatewayConfig:
    velocity_limit: int = 4
    velocity_window_seconds: float = 10.0
    breaker_cooldown_seconds: float = 30.0
    sensitive_actions: set[str] = field(default_factory=lambda: {"read", "download"})
    external_scopes: set[str] = field(default_factory=lambda: {"external", "public"})
    trigger_review_on_trip: bool = True
