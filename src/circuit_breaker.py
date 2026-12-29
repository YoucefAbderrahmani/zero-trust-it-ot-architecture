"""Anti-flapping hysteresis risk state machine and OT Fail-Safe Circuit Breaker.

Implements core control invariants from the Adaptive IT/OT Zero Trust design:
- Exponential time decay of behavioral risk scores.
- Hysteresis thresholds to prevent rapid decision oscillation (anti-flapping).
- Deterministic Fail-Safe Circuit Breaker falling back to ABAC when UEBA latency
  exceeds the operational budget or consecutive health failures occur.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math


class TrustState(str, Enum):
    NORMAL = "NORMAL"
    STEP_UP_MFA = "STEP_UP_MFA"
    READ_ONLY = "READ_ONLY"
    REVOKE = "REVOKE"


class CircuitMode(str, Enum):
    ADAPTIVE_ZTA = "ADAPTIVE_ZTA"
    FAIL_SAFE_ABAC = "FAIL_SAFE_ABAC"


@dataclass
class HysteresisConfig:
    # Escalation thresholds (rising risk)
    up_step_up: float = 0.45
    up_read_only: float = 0.70
    up_revoke: float = 0.88
    # Recovery thresholds (falling risk, strictly lower to avoid flapping)
    down_from_read_only: float = 0.55
    down_from_step_up: float = 0.30
    # Half-life (seconds) for exponential temporal risk decay
    decay_half_life_sec: float = 300.0


class RiskStateMachine:
    """Tracks a session's time-decayed risk score with anti-flapping hysteresis."""

    def __init__(self, config: HysteresisConfig | None = None) -> None:
        self.cfg = config or HysteresisConfig()
        self.score: float = 0.0
        self.state: TrustState = TrustState.NORMAL

    def apply_decay(self, elapsed_seconds: float) -> float:
        if elapsed_seconds > 0 and self.cfg.decay_half_life_sec > 0:
            decay_factor = math.pow(0.5, elapsed_seconds / self.cfg.decay_half_life_sec)
            self.score = max(0.0, min(1.0, self.score * decay_factor))
        return self.score

    def update(self, observed_risk: float, elapsed_seconds: float = 0.0) -> TrustState:
        """Merge a new UEBA risk observation [0.0, 1.0] and evaluate state transition."""
        observed = max(0.0, min(1.0, float(observed_risk)))
        decayed = self.apply_decay(elapsed_seconds)
        # Keep the higher of decayed prior risk or new spike; smooth downward recovery.
        self.score = max(decayed, observed) if observed >= decayed else (0.5 * decayed + 0.5 * observed)

        # Once revoked, a session cannot auto-recover without fresh authentication.
        if self.state == TrustState.REVOKE:
            return self.state

        if self.score >= self.cfg.up_revoke:
            self.state = TrustState.REVOKE
        elif self.score >= self.cfg.up_read_only:
            self.state = TrustState.READ_ONLY
        elif self.state == TrustState.READ_ONLY:
            if self.score <= self.cfg.down_from_read_only:
                self.state = TrustState.STEP_UP_MFA if self.score > self.cfg.down_from_step_up else TrustState.NORMAL
        elif self.state == TrustState.STEP_UP_MFA:
            if self.score <= self.cfg.down_from_step_up:
                self.state = TrustState.NORMAL
        elif self.score >= self.cfg.up_step_up:
            self.state = TrustState.STEP_UP_MFA

        return self.state


class FailSafeCircuitBreaker:
    """Trips to deterministic FAIL_SAFE_ABAC if UEBA degrades or becomes unavailable."""

    def __init__(
        self,
        *,
        max_latency_ms: float = 150.0,
        failure_threshold: int = 3,
        recovery_successes: int = 2,
    ) -> None:
        self.max_latency_ms = max_latency_ms
        self.failure_threshold = failure_threshold
        self.recovery_successes = recovery_successes
        self.mode: CircuitMode = CircuitMode.ADAPTIVE_ZTA
        self._consecutive_failures: int = 0
        self._consecutive_successes: int = 0

    def record_observation(self, *, healthy: bool, latency_ms: float) -> CircuitMode:
        within_sla = healthy and latency_ms <= self.max_latency_ms
        if not within_sla:
            self._consecutive_failures += 1
            self._consecutive_successes = 0
            if self._consecutive_failures >= self.failure_threshold:
                self.mode = CircuitMode.FAIL_SAFE_ABAC
        else:
            self._consecutive_failures = 0
            if self.mode == CircuitMode.FAIL_SAFE_ABAC:
                self._consecutive_successes += 1
                if self._consecutive_successes >= self.recovery_successes:
                    self.mode = CircuitMode.ADAPTIVE_ZTA
                    self._consecutive_successes = 0
        return self.mode
