"""
auth.py
=======

Login and per-user keypair management.

Each user has:
    - a password, stored ONLY as a salted scrypt digest
    - a keypair from the active crypto suite (hybrid ML-KEM/ML-DSA by
      default, see crypto_suite.py) where the private key is encrypted
      at rest using the password as the unwrap key

A successful login decrypts the private key into RAM for the duration of
the session. The Session object holds it; closing the session drops the
reference. Not bullet-proof against a memory-scraping attacker but it's
the right level of paranoia for an academic reference build.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from typing import Any

from . import crypto_suite
from . import crypto_utils as cu
from .audit_log import AuditLog
from .database import Database
from .roles import Role


@dataclass
class Session:
    """An authenticated session. Holds the unwrapped private key."""
    user_id: str
    role: str
    private_key: Any   # HybridPrivateKey or RSAPrivateKey; see crypto_suite
    public_key: Any
    started_at: str

    def __repr__(self) -> str:
        # Never print the private key, even by accident.
        return (f"<Session user={self.user_id} role={self.role} "
                f"started={self.started_at}>")


class AuthService:
    """Registration + login."""

    def __init__(self, db: Database, audit: AuditLog):
        self.db = db
        self.audit = audit

    # ----- registration ---------------------------------------------------

    def create_user(self, *, user_id: str, password: str, role: str,
                    consent_recorded: bool = True) -> None:
        """Provision a brand new user."""
        if self.db.get_user(user_id) is not None:
            raise ValueError(f"User '{user_id}' already exists")
        if role not in {r.value for r in Role}:
            raise ValueError(f"Unknown role '{role}'")

        # Password: salt + scrypt digest. We never store the password itself.
        pw_salt, pw_digest = cu.hash_password(password)

        # Generate a keypair in the active suite, encrypt the private key
        # with the user's login password.
        suite = crypto_suite.active()
        priv = suite.generate()
        pub_pem = suite.dump_public(priv.public_key())
        wrapped_priv_pem = suite.seal_private(priv, password)

        self.db.create_user(
            user_id=user_id, role=role,
            pw_salt=pw_salt, pw_digest=pw_digest,
            wrapped_priv_pem=wrapped_priv_pem, public_pem=pub_pem,
            consent_recorded=int(bool(consent_recorded)),
        )
        self.audit.record(actor_id="system", action="create_user",
                          resource=user_id, outcome="success",
                          detail=f"role={role} suite={suite.name}")

    # ----- login ----------------------------------------------------------

    def login(self, user_id: str, password: str) -> Session:
        """Authenticate the user and return a Session.

        Note the constant-time-ish behaviour: if the user does not exist we
        STILL run a scrypt hash, then return the same error message. This
        stops an attacker timing the response to enumerate valid user IDs.
        """
        user = self.db.get_user(user_id)
        if user is None:
            # Run a dummy scrypt to keep the response time consistent.
            cu.hash_password(password)
            self.audit.record(actor_id=user_id, action="login",
                              outcome="failure", detail="unknown user")
            raise PermissionError("Invalid credentials")

        if not cu.verify_password(password, bytes(user["pw_salt"]),
                                  bytes(user["pw_digest"])):
            self.audit.record(actor_id=user_id, action="login",
                              outcome="failure", detail="bad password")
            raise PermissionError("Invalid credentials")

        # Password was right -- now decrypt the private key with it.
        try:
            priv = crypto_suite.open_private(
                bytes(user["wrapped_priv_pem"]), password)
        except Exception:
            # Should not happen if the password verified, but defensive.
            self.audit.record(actor_id=user_id, action="login",
                              outcome="failure", detail="key unwrap failed")
            raise PermissionError("Invalid credentials")

        sess = Session(
            user_id=user_id,
            role=user["role"],
            private_key=priv,
            public_key=priv.public_key(),
            started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        self.audit.record(actor_id=user_id, action="login", outcome="success")
        return sess

    # ----- public-key directory ------------------------------------------

    def get_public_key(self, user_id: str) -> Any:
        """Look up another user's public key (for wrapping a DEK to them)."""
        user = self.db.get_user(user_id)
        if user is None:
            raise KeyError(f"No such user: {user_id}")
        return crypto_suite.load_public(bytes(user["public_pem"]))
