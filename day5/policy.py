"""Explicit allow-list policy. Unlisted combinations are denied."""
from dataclasses import dataclass, field


@dataclass
class Policy:
    allowed: set[tuple[str, str, str]] = field(default_factory=set)

    def allows(self, identity: str, action: str, resource: str) -> bool:
        return (identity, action, resource) in self.allowed

    def grant(self, identity: str, action: str, resource: str) -> None:
        self.allowed.add((identity, action, resource))
