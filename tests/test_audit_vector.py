"""The browser demo (docs/chain.js) is checked against this same vector by
tests/chain.test.mjs, so both must agree with the real AuditLog code."""

import json
import sqlite3
from pathlib import Path

from src.audit_log import AuditLog
from src.database import Database

VECTOR = json.loads((Path(__file__).parent / "audit_chain_vector.json").read_text("utf-8"))


def _log(tmp_path):
    db = Database(tmp_path / "v.db")
    for e in VECTOR["entries"]:
        db.append_audit(ts=e["ts"], actor_id=e["actor_id"], action=e["action"],
                        resource=e["resource"], outcome=e["outcome"], detail=e["detail"],
                        prev_hash=bytes.fromhex(e["prev_hash"]),
                        entry_hmac=bytes.fromhex(e["entry_hmac"]))
    with sqlite3.connect(db.path) as c:  # keep the vector's seq numbers
        for i, e in enumerate(VECTOR["entries"], 1):
            c.execute("UPDATE audit_log SET seq=? WHERE seq=?", (e["seq"] + 1000, i))
        c.execute("UPDATE audit_log SET seq=seq-1000")
    return db, AuditLog(db, bytes.fromhex(VECTOR["key_hex"]))


def test_vector_verifies(tmp_path):
    _, log = _log(tmp_path)
    assert log.verify_chain() == (True, f"Audit log OK ({len(VECTOR['entries'])} entries verified)")


def test_vector_edit_and_delete_break_where_expected(tmp_path):
    db, log = _log(tmp_path)
    with sqlite3.connect(db.path) as c:
        c.execute("UPDATE audit_log SET outcome='success' WHERE seq=12")
    assert log.verify_chain() == (False, "Chain broken at seq=12 (action=decrypt)")
    with sqlite3.connect(db.path) as c:
        c.execute("UPDATE audit_log SET outcome='denied' WHERE seq=12")
        c.execute("DELETE FROM audit_log WHERE seq=9")
    assert log.verify_chain() == (False, "Chain broken at seq=10 (action=publish_finding)")
