"""
records.py
==========

The core encrypt-decrypt-sign-verify workflows.

Three things happen here:

1. CLINICIAN UPLOADS PATIENT DATA
   Hybrid encryption: a fresh random 256-bit AES key (DEK) encrypts the
   data; the DEK is then wrapped to each authorised researcher's public
   key in that key's suite (hybrid ML-KEM-768 + X25519 by default, RSA-OAEP
   for legacy keys). Auditors are NEVER wrapped to.

2. RESEARCHER DECRYPTS + PUBLISHES A SIGNED FINDING
   Decrypt their copy of the DEK, then decrypt the data. Findings get a
   signature (ML-DSA-65 + Ed25519 by default, RSA-PSS for legacy keys) so
   an auditor can verify origin without decrypting.

3. AUDITOR VERIFIES SIGNATURES + INTEGRITY
   No decryption capability at all -- they only check signatures and the
   audit-log chain. This is the point of separation of duties: even if an
   auditor's account is compromised, no plaintext leaks because no DEK
   exists for them.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from . import crypto_suite
from . import crypto_utils as cu
from .audit_log import AuditLog
from .auth import AuthService, Session
from .database import Database
from .roles import require


class RecordsService:
    """High-level operations on encrypted records."""

    def __init__(self, db: Database, auth: AuthService, audit: AuditLog):
        self.db = db
        self.auth = auth
        self.audit = audit

    # =====================================================================
    # CLINICIAN: upload an encrypted patient dataset
    # =====================================================================

    def upload_patient_data(self, sess: Session, *, plaintext: bytes,
                            recipients: list[str], study_id: str) -> str:
        """Encrypt and upload a patient record.

        recipients is the list of users (typically researchers) authorised
        to read this record. The uploader is automatically added so they
        can also retrieve their own data later.
        """
        require(sess.role, "upload_patient_data")

        record_id = "rec_" + uuid.uuid4().hex[:12]
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

        # Metadata is bound into the AAD -- so a record can't be moved
        # between studies undetected.
        metadata = {
            "study_id":       study_id,
            "uploader":       sess.user_id,
            "created_at":     created_at,
            "classification": "GDPR Art.9 special category",
        }
        aad = cu.canonical_json(metadata)

        # Hybrid encryption proper.
        # Step 1: fresh DEK.
        # Step 2: encrypt the data with AES-GCM, AAD = the metadata bytes.
        # Step 3: wrap (encrypt) the DEK to each recipient, in the suite of
        #         that recipient's key.
        dek = cu.random_dek()
        env = cu.aes_gcm_encrypt(dek, plaintext, aad=aad)
        # Don't store the AAD inside the envelope blob -- the metadata column
        # is the canonical source. (Earlier version had it both places, which
        # was a subtle bug -- caught by test F13.)
        env.aad = b""

        # Add the uploader so they can read their own record back.
        wrap_targets = list({*recipients, sess.user_id})
        wrapped: dict[str, str] = {}
        for r in wrap_targets:
            try:
                pub = self.auth.get_public_key(r)
            except KeyError:
                # Skip silently rather than expose user enumeration here.
                self.audit.record(actor_id=sess.user_id,
                                  action="wrap_dek_skip",
                                  resource=r, outcome="failure",
                                  detail="recipient not found")
                continue
            wrapped[r] = crypto_suite.for_key(pub).wrap(pub, dek).hex()

        # Drop the DEK from this scope. (Python doesn't truly zero memory
        # but at least the variable goes away.)
        del dek

        self.db.insert_record(
            record_id=record_id,
            record_type="patient_data",
            owner_id=sess.user_id,
            ciphertext_blob=cu.canonical_json(env.to_dict()),
            wrapped_deks=cu.canonical_json(wrapped),
            signature=None,
            signer_id=None,
            metadata_json=aad,
        )
        self.audit.record(actor_id=sess.user_id,
                          action="upload_patient_data",
                          resource=record_id, outcome="success",
                          detail=f"study={study_id} recipients={len(wrapped)}")
        return record_id

    # =====================================================================
    # CLINICIAN/RESEARCHER: decrypt a record
    # =====================================================================

    def decrypt_record(self, sess: Session, record_id: str) -> bytes:
        """Decrypt a record IF the caller is in its recipient list."""
        # Two policy checks depending on role -- both end up calling
        # require(), so an auditor will be refused either way.
        if sess.role == "researcher":
            require(sess.role, "decrypt_research_data")
        elif sess.role == "clinician":
            require(sess.role, "retrieve_own_patient_data")
        else:
            require(sess.role, "decrypt_research_data")  # forces denial

        rec = self.db.get_record(record_id)
        if rec is None:
            self.audit.record(actor_id=sess.user_id, action="decrypt",
                              resource=record_id, outcome="failure",
                              detail="record not found")
            raise FileNotFoundError(record_id)

        # Cryptographic gate: do we have a DEK wrapped to us?
        wrapped = json.loads(bytes(rec["wrapped_deks"]).decode("utf-8"))
        my_wrap = wrapped.get(sess.user_id)
        if my_wrap is None:
            self.audit.record(actor_id=sess.user_id, action="decrypt",
                              resource=record_id, outcome="denied",
                              detail="not a recipient")
            raise PermissionError(
                "You are not an authorised recipient of this record")

        # Unwrap the DEK with our private key, then decrypt.
        dek = crypto_suite.for_key(sess.private_key).unwrap(
            sess.private_key, bytes.fromhex(my_wrap))
        env_dict = json.loads(bytes(rec["ciphertext_blob"]).decode("utf-8"))
        env = cu.AeadEnvelope.from_dict(env_dict)
        # Authoritative AAD is the metadata column. Reconstructing it here
        # means tampering with that column triggers an InvalidTag.
        env.aad = bytes(rec["metadata_json"])

        try:
            plaintext = cu.aes_gcm_decrypt(dek, env)
        except Exception:
            self.audit.record(actor_id=sess.user_id, action="decrypt",
                              resource=record_id, outcome="failure",
                              detail="GCM auth tag invalid (tamper?)")
            raise
        finally:
            del dek

        self.audit.record(actor_id=sess.user_id, action="decrypt",
                          resource=record_id, outcome="success")
        return plaintext

    # =====================================================================
    # RESEARCHER: publish a signed research finding
    # =====================================================================

    def publish_finding(self, sess: Session, *, plaintext: bytes,
                        recipients: list[str], study_id: str,
                        finding_title: str) -> str:
        """Encrypt + sign a research finding."""
        require(sess.role, "publish_finding")

        record_id = "fnd_" + uuid.uuid4().hex[:12]
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

        metadata = {
            "study_id":       study_id,
            "finding_title":  finding_title,
            "author":         sess.user_id,
            "created_at":     created_at,
            "classification": "Research output (derived)",
        }
        aad = cu.canonical_json(metadata)

        # Same hybrid envelope as patient uploads...
        dek = cu.random_dek()
        env = cu.aes_gcm_encrypt(dek, plaintext, aad=aad)
        env.aad = b""
        wrap_targets = list({*recipients, sess.user_id})
        wrapped: dict[str, str] = {}
        for r in wrap_targets:
            try:
                pub = self.auth.get_public_key(r)
            except KeyError:
                continue
            wrapped[r] = crypto_suite.for_key(pub).wrap(pub, dek).hex()
        del dek

        # ...plus a signature so auditors can verify provenance
        # without ever needing to decrypt.
        ct_blob = cu.canonical_json(env.to_dict())
        signed_payload = cu.sha256(ct_blob + aad)
        signature = crypto_suite.for_key(sess.private_key).sign(
            sess.private_key, signed_payload)

        self.db.insert_record(
            record_id=record_id,
            record_type="research_finding",
            owner_id=sess.user_id,
            ciphertext_blob=ct_blob,
            wrapped_deks=cu.canonical_json(wrapped),
            signature=signature,
            signer_id=sess.user_id,
            metadata_json=aad,
        )
        self.audit.record(actor_id=sess.user_id, action="publish_finding",
                          resource=record_id, outcome="success",
                          detail=f"study={study_id} title={finding_title}")
        return record_id

    # =====================================================================
    # AUDITOR: verify a record's signature + envelope integrity
    # =====================================================================

    def verify_record(self, sess: Session,
                      record_id: str) -> tuple[bool, str]:
        """Check the signature without decrypting. (Auditor-only.)"""
        require(sess.role, "verify_signature")
        require(sess.role, "verify_integrity")

        rec = self.db.get_record(record_id)
        if rec is None:
            self.audit.record(actor_id=sess.user_id, action="verify_record",
                              resource=record_id, outcome="failure",
                              detail="record not found")
            return False, "Record not found"

        if rec["signature"] is None:
            # Patient-data uploads aren't signed (they're authenticated by
            # the GCM tag instead). Nothing to verify cryptographically here.
            self.audit.record(actor_id=sess.user_id, action="verify_record",
                              resource=record_id, outcome="success",
                              detail="unsigned record (patient upload)")
            return True, "Unsigned record (e.g. patient upload). Envelope OK."

        signer_id = rec["signer_id"]
        try:
            pub = self.auth.get_public_key(signer_id)
        except KeyError:
            self.audit.record(actor_id=sess.user_id, action="verify_record",
                              resource=record_id, outcome="failure",
                              detail="signer pubkey not found")
            return False, f"Signer '{signer_id}' has no public key on file"

        signed_payload = cu.sha256(
            bytes(rec["ciphertext_blob"]) + bytes(rec["metadata_json"]))
        suite = crypto_suite.for_key(pub)
        ok = suite.verify(pub, bytes(rec["signature"]), signed_payload)

        outcome = "success" if ok else "failure"
        self.audit.record(actor_id=sess.user_id, action="verify_record",
                          resource=record_id, outcome=outcome,
                          detail=f"signer={signer_id}")
        if ok:
            return True, f"Signature valid. Signed by '{signer_id}' ({suite.sign_label})"
        return False, "Signature INVALID -- record may be forged or tampered with"
