"""SHA-256 hash-chained tamper-evident audit log for IT/OT Zero Trust decisions.

Each audit entry hashes its canonical JSON payload together with the previous
entry's SHA-256 digest. Any retrospective modification, insertion, or deletion
breaks the chain and is caught by `verify()`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, List, Optional, Tuple


GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditEntry:
    index: int
    timestamp: str
    session_id: str
    actor: str
    action: str
    decision: str
    mode: str
    risk_score: float
    reason_codes: Tuple[str, ...]
    prev_hash: str
    entry_hash: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "actor": self.actor,
            "action": self.action,
            "decision": self.decision,
            "mode": self.mode,
            "risk_score": round(self.risk_score, 4),
            "reason_codes": list(self.reason_codes),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "metadata": self.metadata,
        }


def compute_entry_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class HashChainedAuditLog:
    """In-memory append-only hash-chained audit trail with JSONL export."""

    def __init__(self) -> None:
        self._entries: List[AuditEntry] = []

    @property
    def entries(self) -> Tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def append(
        self,
        *,
        session_id: str,
        actor: str,
        action: str,
        decision: str,
        mode: str,
        risk_score: float,
        reason_codes: Optional[List[str]] = None,
        metadata: Optional[dict[str, Any]] = None,
        timestamp: Optional[str] = None,
    ) -> AuditEntry:
        index = len(self._entries)
        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        reasons = tuple(reason_codes or [])
        meta = dict(metadata or {})

        body = {
            "index": index,
            "timestamp": ts,
            "session_id": session_id,
            "actor": actor,
            "action": action,
            "decision": decision,
            "mode": mode,
            "risk_score": round(float(risk_score), 4),
            "reason_codes": list(reasons),
            "prev_hash": prev_hash,
            "metadata": meta,
        }
        digest = compute_entry_hash(body)
        entry = AuditEntry(
            index=index,
            timestamp=ts,
            session_id=session_id,
            actor=actor,
            action=action,
            decision=decision,
            mode=mode,
            risk_score=round(float(risk_score), 4),
            reason_codes=reasons,
            prev_hash=prev_hash,
            entry_hash=digest,
            metadata=meta,
        )
        self._entries.append(entry)
        return entry

    def verify(self) -> Tuple[bool, str]:
        """Verify every link and SHA-256 digest in the audit chain."""
        expected_prev = GENESIS_HASH
        for expected_idx, entry in enumerate(self._entries):
            if entry.index != expected_idx:
                return False, f"Index mismatch at position {expected_idx}: got {entry.index}"
            if entry.prev_hash != expected_prev:
                return False, f"Broken prev_hash link at index {expected_idx}"
            body = entry.to_dict()
            body.pop("entry_hash")
            recomputed = compute_entry_hash(body)
            if recomputed != entry.entry_hash:
                return False, f"Hash mismatch (tampered payload) at index {expected_idx}"
            expected_prev = entry.entry_hash
        return True, f"Chain valid ({len(self._entries)} entries verified)"

    def export_jsonl(self) -> str:
        return "\n".join(json.dumps(e.to_dict(), sort_keys=True) for e in self._entries)
