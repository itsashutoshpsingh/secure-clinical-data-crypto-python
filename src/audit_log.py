"""
audit_log.py
============

Tamper-evident audit log. Every entry's HMAC depends on the previous entry's
HMAC, like a tiny one-purpose blockchain. Removing or modifying any past
entry breaks the chain at that point and the auditor's verify routine
catches it.

Why I bothered with this: GDPR Article 5(2) requires the controller to be
able to *demonstrate* compliance. A log a malicious DBA can silently edit
demonstrates nothing. This log can be torn apart by an auditor in one pass.

The HMAC key lives in the system_meta table for this reference build. In
a real deployment it would live in an HSM/KMS so the database operator
can't read it.
"""

from __future__ import annotations

from datetime import datetime, timezone

from .crypto_utils import canonical_json, hmac_sha256, sha256
from .database import Database


# All-zero starting hash -- the chain anchors here.
GENESIS_PREV_HASH = b"\x00" * 32


def _entry_payload(actor_id: str | None, action: str,
                   resource: str | None, outcome: str,
                   detail: str | None, prev_hash: bytes,
                   ts: str) -> bytes:
    """Canonical bytes used as input to the HMAC of one entry.

    Done as canonical JSON so the bytes are reproducible -- if I just
    did str.format(...) the verifier might disagree about whitespace.
    """
    return canonical_json({
        "ts":        ts,
        "actor_id":  actor_id,
        "action":    action,
        "resource":  resource,
        "outcome":   outcome,
        "detail":    detail,
        "prev_hash": prev_hash.hex(),
    })


class AuditLog:
    """Append-and-verify audit log."""

    def __init__(self, db: Database, hmac_key: bytes):
        self.db = db
        self.hmac_key = hmac_key

    # ----- writing --------------------------------------------------------

    def record(self, *, actor_id: str | None, action: str,
               resource: str | None = None, outcome: str = "success",
               detail: str | None = None) -> None:
        """Append one entry. Computes the HMAC chained from the previous one."""
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        prev_hash = self._tail_hash()
        payload = _entry_payload(actor_id, action, resource, outcome,
                                 detail, prev_hash, ts)
        entry_hmac = hmac_sha256(self.hmac_key, payload)
        self.db.append_audit(ts=ts, actor_id=actor_id, action=action,
                             resource=resource, outcome=outcome,
                             detail=detail, prev_hash=prev_hash,
                             entry_hmac=entry_hmac)

    # ----- verifying ------------------------------------------------------

    def _tail_hash(self) -> bytes:
        """Return SHA-256 of the most recent entry's HMAC, or genesis."""
        rows = self.db.list_audit()
        if not rows:
            return GENESIS_PREV_HASH
        return sha256(bytes(rows[-1]["entry_hmac"]))

    def verify_chain(self) -> tuple[bool, str]:
        """Walk the whole log, recompute each HMAC, check the chain.

        Returns (ok, message). ok=False means tampering was detected.
        """
        prev_hash = GENESIS_PREV_HASH
        rows = self.db.list_audit()
        for row in rows:
            payload = _entry_payload(
                actor_id=row["actor_id"],
                action=row["action"],
                resource=row["resource"],
                outcome=row["outcome"],
                detail=row["detail"],
                prev_hash=prev_hash,
                ts=row["ts"],
            )
            expected = hmac_sha256(self.hmac_key, payload)
            actual = bytes(row["entry_hmac"])
            if expected != actual:
                return (False,
                        f"Chain broken at seq={row['seq']} "
                        f"(action={row['action']})")
            prev_hash = sha256(actual)
        return True, f"Audit log OK ({len(rows)} entries verified)"
