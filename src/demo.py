"""Runnable scenario walkthrough of the core IT/OT Zero Trust safety primitives."""

from __future__ import annotations

from src.audit_chain import HashChainedAuditLog
from src.circuit_breaker import CircuitMode, FailSafeCircuitBreaker, RiskStateMachine


def run_demo() -> None:
    session_id = "sess-ot-2027-001"
    actor = "eng.substation_a"
    rsm = RiskStateMachine()
    breaker = FailSafeCircuitBreaker(max_latency_ms=150.0, failure_threshold=2, recovery_successes=2)
    audit = HashChainedAuditLog()

    print("=== Adaptive IT/OT Zero Trust Core Walkthrough ===\n")

    # Step 1: Normal read telemetry
    state = rsm.update(observed_risk=0.12)
    mode = breaker.record_observation(healthy=True, latency_ms=18.0)
    audit.append(
        session_id=session_id,
        actor=actor,
        action="read:plc_telemetry",
        decision="allow",
        mode=mode.value,
        risk_score=rsm.score,
        reason_codes=["session_trusted"],
    )
    print(f"[1] Normal Read         -> state={state.value:<12} mode={mode.value:<14} risk={rsm.score:.2f}")

    # Step 2: Posture drift + anomalous command sequence -> READ_ONLY
    state = rsm.update(observed_risk=0.76, elapsed_seconds=30)
    audit.append(
        session_id=session_id,
        actor=actor,
        action="write:modbus_coil_04",
        decision="deny",
        mode=mode.value,
        risk_score=rsm.score,
        reason_codes=["posture_drift", "anomalous_sequence"],
    )
    print(f"[2] Suspicious OT Write -> state={state.value:<12} decision=DENY        risk={rsm.score:.2f}")

    # Step 3: UEBA engine latency spike / outage -> trips Fail-Safe ABAC
    breaker.record_observation(healthy=False, latency_ms=420.0)
    mode = breaker.record_observation(healthy=False, latency_ms=510.0)
    assert mode == CircuitMode.FAIL_SAFE_ABAC
    audit.append(
        session_id=session_id,
        actor=actor,
        action="read:alarm_status",
        decision="allow",
        mode=mode.value,
        risk_score=rsm.score,
        reason_codes=["ueba_unavailable_deterministic_fallback"],
    )
    print(f"[3] UEBA Outage         -> circuit={mode.value} (OT read continuity preserved)")

    # Step 4: Supervised Human-in-the-Loop Break-Glass override
    audit.append(
        session_id=session_id,
        actor="sup.control_room",
        action="write:emergency_valve_shutdown",
        decision="allow",
        mode="BREAK_GLASS",
        risk_score=rsm.score,
        reason_codes=["emergency_break_glass_approved"],
        metadata={"ticket_id": "INC-2027-0412"},
    )
    print("[4] Break-Glass Action  -> decision=ALLOW (ticket=INC-2027-0412, logged permanently)")

    ok, msg = audit.verify()
    print(f"\n[Audit Verification] {ok} - {msg}")


if __name__ == "__main__":
    run_demo()
