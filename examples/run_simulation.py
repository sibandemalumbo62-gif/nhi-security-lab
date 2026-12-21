"""Run a harmless, deterministic compromised-token scenario."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from day5 import ActionRequest, ContainmentGateway, GatewayConfig, Policy  # noqa: E402


def main() -> None:
    now = [1_000.0]
    policy = Policy()
    policy.grant("svc-demo-agent", "read", "internal-config")
    policy.grant("svc-demo-agent", "send", "external-sink")
    policy.grant("svc-demo-agent", "read", "internal-reports")

    gateway = ContainmentGateway(
        policy,
        GatewayConfig(
            velocity_limit=4,
            velocity_window_seconds=10,
            breaker_cooldown_seconds=30,
        ),
        clock=lambda: now[0],
        audit_path=ROOT / "reports" / "day5-demo-audit.jsonl",
    )

    scenario = [
        ActionRequest("svc-demo-agent", "read", "internal-config", "internal", 1000.0),
        ActionRequest("svc-demo-agent", "send", "external-sink", "external", 1001.0),
        ActionRequest("svc-demo-agent", "read", "internal-reports", "internal", 1002.0),
    ]

    print("DAY 5 — ROGUE AGENT & TOKEN CONTAINMENT")
    print("=" * 48)
    for number, request in enumerate(scenario, start=1):
        decision = gateway.evaluate(request)
        print(f"{number}. {request.action} -> {request.resource}")
        print(f"   Decision: {decision.status.value.upper()}")
        print(f"   Reason:   {decision.reason}")
        if decision.review_id:
            print(f"   Review:   pending ({decision.review_id})")
        print(f"   Breaker:  {'OPEN' if decision.circuit_open else 'closed'}")

    print("\nA further request is attempted while the breaker is open:")
    follow_up = gateway.evaluate(
        ActionRequest("svc-demo-agent", "read", "internal-reports", "internal", 1003.0)
    )
    print(f"Decision: {follow_up.status.value.upper()}")
    print(f"Reason:   {follow_up.reason}")
    print(f"\nAudit events recorded: {len(gateway.audit_events)}")
    print(f"Audit file: {ROOT / 'reports' / 'day5-demo-audit.jsonl'}")
    print("No real files, credentials, or network services were accessed.")


if __name__ == "__main__":
    main()
