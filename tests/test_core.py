"""Unit tests for hash-chained audit logs, hysteresis state machine, and fail-safe breaker."""

from __future__ import annotations

from dataclasses import replace
import unittest

from src.audit_chain import HashChainedAuditLog
from src.circuit_breaker import (
    CircuitMode,
    FailSafeCircuitBreaker,
    RiskStateMachine,
    TrustState,
)


class TestHashChainedAuditLog(unittest.TestCase):
    def test_valid_chain_verification(self) -> None:
        log = HashChainedAuditLog()
        log.append(
            session_id="s1",
            actor="alice",
            action="read:historian",
            decision="allow",
            mode="ADAPTIVE_ZTA",
            risk_score=0.1,
            reason_codes=["session_trusted"],
        )
        log.append(
            session_id="s1",
            actor="alice",
            action="write:plc",
            decision="deny",
            mode="ADAPTIVE_ZTA",
            risk_score=0.82,
            reason_codes=["anomalous_sequence", "posture_drift"],
        )
        ok, msg = log.verify()
        self.assertTrue(ok, msg)
        self.assertEqual(len(log.entries), 2)

    def test_detects_tampered_entry(self) -> None:
        log = HashChainedAuditLog()
        log.append(
            session_id="s2",
            actor="bob",
            action="write:coil",
            decision="deny",
            mode="ADAPTIVE_ZTA",
            risk_score=0.91,
            reason_codes=["posture_drift"],
        )
        log.append(
            session_id="s2",
            actor="bob",
            action="read:status",
            decision="allow",
            mode="FAIL_SAFE_ABAC",
            risk_score=0.91,
            reason_codes=["ueba_unavailable_deterministic_fallback"],
        )
        # Simulate an attacker altering the first audit record decision from deny -> allow
        log._entries[0] = replace(log._entries[0], decision="allow")
        ok, msg = log.verify()
        self.assertFalse(ok)
        self.assertIn("Hash mismatch", msg)


class TestRiskStateMachineAndCircuitBreaker(unittest.TestCase):
    def test_hysteresis_prevents_flapping(self) -> None:
        rsm = RiskStateMachine()
        self.assertEqual(rsm.update(0.50), TrustState.STEP_UP_MFA)
        # Dropping slightly below up_step_up (0.45) must NOT immediately flap back to NORMAL
        self.assertEqual(rsm.update(0.40), TrustState.STEP_UP_MFA)
        # Sustained low risk + time decay brings the session safely back to NORMAL
        self.assertEqual(rsm.update(0.05, elapsed_seconds=600), TrustState.NORMAL)

    def test_revoke_is_terminal_for_session(self) -> None:
        rsm = RiskStateMachine()
        self.assertEqual(rsm.update(0.92), TrustState.REVOKE)
        # Even after long idle decay, a revoked session requires fresh re-authentication
        self.assertEqual(rsm.update(0.0, elapsed_seconds=3600), TrustState.REVOKE)

    def test_fail_safe_breaker_trips_and_recovers(self) -> None:
        cb = FailSafeCircuitBreaker(max_latency_ms=150.0, failure_threshold=3, recovery_successes=2)
        self.assertEqual(cb.record_observation(healthy=True, latency_ms=25.0), CircuitMode.ADAPTIVE_ZTA)
        self.assertEqual(cb.record_observation(healthy=True, latency_ms=220.0), CircuitMode.ADAPTIVE_ZTA)
        self.assertEqual(cb.record_observation(healthy=False, latency_ms=300.0), CircuitMode.ADAPTIVE_ZTA)
        # Third consecutive SLA breach trips to FAIL_SAFE_ABAC
        self.assertEqual(cb.record_observation(healthy=False, latency_ms=400.0), CircuitMode.FAIL_SAFE_ABAC)
        # Single healthy probe is not enough to re-close circuit
        self.assertEqual(cb.record_observation(healthy=True, latency_ms=30.0), CircuitMode.FAIL_SAFE_ABAC)
        # Second consecutive healthy probe restores ADAPTIVE_ZTA
        self.assertEqual(cb.record_observation(healthy=True, latency_ms=28.0), CircuitMode.ADAPTIVE_ZTA)


if __name__ == "__main__":
    unittest.main()
