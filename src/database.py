"""
database.py
===========

SQLite persistence layer. I picked SQLite because anyone can run the
whole project from a single file with zero setup -- no Postgres, no Docker.

The database never sees plaintext anything. Every row in `records` is an
encrypted blob; every row in `users` is a salted hash plus an
encrypted-at-rest private key; every row in `audit_log` is HMAC-chained.
If anyone dumps the .db file with `sqlite3` they will see only ciphertexts.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path


# I keep the schema as a plain string so it lives next to the documentation
# of what each table is for.
SCHEMA = """
-- Users: identity, role, password material, keypair (hybrid PQ or legacy RSA).
CREATE TABLE IF NOT EXISTS users (
    user_id           TEXT PRIMARY KEY,
    role              TEXT NOT NULL CHECK (role IN ('researcher','clinician','auditor')),
    pw_salt           BLOB NOT NULL,
    pw_digest         BLOB NOT NULL,    -- scrypt output
    wrapped_priv_pem  BLOB NOT NULL,    -- private key(s), password-encrypted
    public_pem        BLOB NOT NULL,    -- public key(s), plain
    created_at        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    consent_recorded  INTEGER NOT NULL DEFAULT 0
);

-- Records: encrypted patient datasets and signed research findings.
CREATE TABLE IF NOT EXISTS records (
    record_id        TEXT PRIMARY KEY,
    record_type      TEXT NOT NULL CHECK (record_type IN ('patient_data','research_finding')),
    owner_id         TEXT NOT NULL,
    ciphertext_blob  BLOB NOT NULL,    -- canonical-JSON of AeadEnvelope
    wrapped_deks     BLOB NOT NULL,    -- canonical-JSON {recipient_id: hex(wrapped DEK)}
    signature        BLOB,             -- suite signature, findings only
    signer_id        TEXT,             -- who signed it
    metadata_json    BLOB NOT NULL,    -- canonical metadata, doubles as AAD
    created_at       TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (owner_id) REFERENCES users(user_id)
);

-- Tamper-evident audit log: each row's HMAC depends on the previous row's HMAC.
CREATE TABLE IF NOT EXISTS audit_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    actor_id    TEXT,
    action      TEXT NOT NULL,
    resource    TEXT,
    outcome     TEXT NOT NULL CHECK (outcome IN ('success','failure','denied')),
    detail      TEXT,
    prev_hash   BLOB NOT NULL,
    entry_hmac  BLOB NOT NULL
);

-- Tiny key/value table for system-level state (e.g. the audit-log HMAC key).
CREATE TABLE IF NOT EXISTS system_meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
"""


class Database:
    """Thin wrapper around sqlite3. All access goes through here."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def _conn(self):
        """Open a connection. Always close it; rollback on exception."""
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # -- system_meta -------------------------------------------------------

    def set_meta(self, key: str, value: bytes) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO system_meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value))

    def get_meta(self, key: str) -> bytes | None:
        with self._conn() as c:
            row = c.execute("SELECT value FROM system_meta WHERE key=?",
                            (key,)).fetchone()
            return bytes(row["value"]) if row else None

    # -- users -------------------------------------------------------------

    def create_user(self, **fields) -> None:
        with self._conn() as c:
            c.execute(
                """INSERT INTO users (user_id, role, pw_salt, pw_digest,
                                      wrapped_priv_pem, public_pem,
                                      consent_recorded)
                   VALUES (:user_id, :role, :pw_salt, :pw_digest,
                           :wrapped_priv_pem, :public_pem, :consent_recorded)""",
                fields)

    def get_user(self, user_id: str) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM users WHERE user_id=?",
                            (user_id,)).fetchone()
            return dict(row) if row else None

    def list_users(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT user_id, role, created_at, consent_recorded "
                "FROM users ORDER BY user_id").fetchall()
            return [dict(r) for r in rows]

    # -- records -----------------------------------------------------------

    def insert_record(self, **fields) -> None:
        with self._conn() as c:
            c.execute(
                """INSERT INTO records (record_id, record_type, owner_id,
                                        ciphertext_blob, wrapped_deks,
                                        signature, signer_id, metadata_json)
                   VALUES (:record_id, :record_type, :owner_id,
                           :ciphertext_blob, :wrapped_deks,
                           :signature, :signer_id, :metadata_json)""",
                fields)

    def get_record(self, record_id: str) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM records WHERE record_id=?",
                            (record_id,)).fetchone()
            return dict(row) if row else None

    def list_records(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT record_id, record_type, owner_id, signer_id, "
                "       created_at "
                "FROM records ORDER BY created_at").fetchall()
            return [dict(r) for r in rows]

    # -- audit log ---------------------------------------------------------

    def append_audit(self, ts: str, actor_id: str | None, action: str,
                     resource: str | None, outcome: str,
                     detail: str | None,
                     prev_hash: bytes, entry_hmac: bytes) -> None:
        with self._conn() as c:
            c.execute(
                """INSERT INTO audit_log
                       (ts, actor_id, action, resource, outcome,
                        detail, prev_hash, entry_hmac)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (ts, actor_id, action, resource, outcome, detail,
                 prev_hash, entry_hmac))

    def list_audit(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
            return [dict(r) for r in rows]
