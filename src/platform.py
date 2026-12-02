"""
platform.py
===========

Single facade that ties everything together. The CLI, the GUI and the
test suite all open one of these instead of wiring up the six modules
each time.
"""

from __future__ import annotations

import os
from pathlib import Path

from .audit_log import AuditLog
from .auth import AuthService
from .database import Database
from .records import RecordsService


# Key under which the audit-log HMAC key is stored in the system_meta table.
# Versioned so we can rotate later if needed.
AUDIT_HMAC_KEY_META = "audit_hmac_key_v1"
AUDIT_HMAC_KEY_LEN = 32


class Platform:
    """The whole platform behind one object."""

    def __init__(self, db: Database):
        self.db = db
        # Load (or generate, if first run) the audit-log HMAC key.
        # In production this would live in an HSM/KMS instead of system_meta.
        key = self.db.get_meta(AUDIT_HMAC_KEY_META)
        if key is None:
            key = os.urandom(AUDIT_HMAC_KEY_LEN)
            self.db.set_meta(AUDIT_HMAC_KEY_META, key)
        self.audit   = AuditLog(self.db, key)
        self.auth    = AuthService(self.db, self.audit)
        self.records = RecordsService(self.db, self.auth, self.audit)

    @classmethod
    def open(cls, db_path: str | Path) -> "Platform":
        return cls(Database(db_path))
