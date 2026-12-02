"""
test_scrcp.py
=============

Functional + security test suite for SCRCP. Runs against a freshly created
database every time, so results are deterministic.

    python -m tests.test_scrcp /tmp/scrcp_test.db

21 tests, named F1..F18 to make them easy to cite.

  Functional       F1  login (3 roles)
                   F2  wrong password rejected
                   F3  unknown user rejected
                   F4  upload persists
                   F5  authorised researcher decrypts
                   F6  finding signed
                   F7  auditor verifies signature
  RBAC             F8  researcher cannot upload PHI
                   F9  clinician cannot publish finding
                   F10 auditor cannot decrypt
                   F11 non-recipient researcher cannot decrypt
  Integrity        F12 GCM detects ciphertext tamper
                   F13 GCM detects metadata (AAD) tamper
                   F14 PSS detects finding tamper
                   F15 audit chain detects deletion
  Compliance       F16 no plaintext PHI in DB file
                   F17 no plaintext password in DB
                   F18 pubkey directory exposes only public material
"""

from __future__ import annotations

import json
import sqlite3
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.platform import Platform                                 # noqa: E402


PASS = "[ PASS ]"
FAIL = "[ FAIL ]"

PATIENT_TEXT = b"PATIENT 12345  DIAGNOSIS Diabetes II  HBA1C 7.4%"
FINDING_TEXT = b"Finding: HBA1C reduction 0.6 across cohort N=42"


class TestRunner:
    __test__ = False  # a runner, not a pytest class; see test_suite below

    def __init__(self, db_path: str):
        if Path(db_path).exists():
            Path(db_path).unlink()
        self.db_path = db_path
        self.plat = Platform.open(db_path)

        # Seed users
        self.plat.auth.create_user(user_id="alice",
                                   password="Researcher#2026",
                                   role="researcher")
        self.plat.auth.create_user(user_id="bob",
                                   password="Clinician#2026",
                                   role="clinician")
        self.plat.auth.create_user(user_id="carol",
                                   password="Auditor#2026",
                                   role="auditor")
        # dave is a researcher who is NOT a recipient -- exercises F11.
        self.plat.auth.create_user(user_id="dave",
                                   password="Researcher#2026",
                                   role="researcher")

        self.results: list[tuple[str, str, str]] = []

    # -- mini test harness -------------------------------------------------

    def _assert(self, name: str, cond: bool, detail: str = "") -> bool:
        tag = PASS if cond else FAIL
        self.results.append((tag, name, detail))
        line = f"{tag} {name}"
        if detail:
            line += f"  -- {detail}"
        print(line)
        return cond

    def _expect_raises(self, name: str, exc_type, fn, *a, **kw) -> bool:
        try:
            fn(*a, **kw)
        except exc_type as e:
            return self._assert(name, True,
                                f"raised {type(e).__name__}: {e}")
        except Exception as e:
            return self._assert(name, False,
                                f"raised wrong type: {type(e).__name__}")
        return self._assert(name, False, "no exception raised")

    # -- the run --------------------------------------------------------

    def run(self) -> int:
        print("=" * 72)
        print("SCRCP functional + security test suite")
        print("=" * 72)

        # ---- F1: login each role -----------------------------------------
        sa = self.plat.auth.login("alice", "Researcher#2026")
        self._assert("F1a researcher login", sa.role == "researcher")
        sb = self.plat.auth.login("bob", "Clinician#2026")
        self._assert("F1b clinician login",  sb.role == "clinician")
        sc = self.plat.auth.login("carol", "Auditor#2026")
        self._assert("F1c auditor login",    sc.role == "auditor")
        sd = self.plat.auth.login("dave",  "Researcher#2026")

        # ---- F2 / F3 -----------------------------------------------------
        self._expect_raises("F2 wrong password rejected", PermissionError,
                            self.plat.auth.login, "alice", "wrong")
        self._expect_raises("F3 unknown user rejected", PermissionError,
                            self.plat.auth.login, "ghost", "anything")

        # ---- F4: clinician upload persists -------------------------------
        rid = self.plat.records.upload_patient_data(
            sb, plaintext=PATIENT_TEXT, recipients=["alice"],
            study_id="STUDY-001")
        self._assert("F4 record persisted",
                     self.plat.db.get_record(rid) is not None)

        # ---- F5: authorised decrypt --------------------------------------
        pt = self.plat.records.decrypt_record(sa, rid)
        self._assert("F5 authorised decrypt yields original",
                     pt == PATIENT_TEXT)

        # ---- F6: signed finding ------------------------------------------
        fid = self.plat.records.publish_finding(
            sa, plaintext=FINDING_TEXT, recipients=["bob"],
            study_id="STUDY-001", finding_title="HBA1C analysis")
        fnd = self.plat.db.get_record(fid)
        self._assert("F6 finding signed",
                     fnd is not None and fnd["signature"] is not None)

        # ---- F7: auditor verifies ----------------------------------------
        ok, msg = self.plat.records.verify_record(sc, fid)
        self._assert("F7 auditor verifies signature", ok, msg)

        # ---- F8 to F11: RBAC ---------------------------------------------
        self._expect_raises("F8 researcher cannot upload PHI",
                            PermissionError,
                            self.plat.records.upload_patient_data,
                            sa, plaintext=b"x", recipients=[],
                            study_id="X")
        self._expect_raises("F9 clinician cannot publish finding",
                            PermissionError,
                            self.plat.records.publish_finding,
                            sb, plaintext=b"x", recipients=[],
                            study_id="X", finding_title="t")
        self._expect_raises("F10 auditor cannot decrypt",
                            PermissionError,
                            self.plat.records.decrypt_record, sc, rid)
        self._expect_raises("F11 non-recipient researcher cannot decrypt",
                            PermissionError,
                            self.plat.records.decrypt_record, sd, rid)

        # ---- F12: ciphertext tamper detected by GCM ---------------------
        with sqlite3.connect(self.db_path) as raw:
            blob = raw.execute(
                "SELECT ciphertext_blob FROM records WHERE record_id=?",
                (rid,)).fetchone()[0]
            d = json.loads(blob.decode("utf-8"))
            ct = bytearray(bytes.fromhex(d["ciphertext"]))
            ct[0] ^= 0x01     # flip a single bit
            d["ciphertext"] = ct.hex()
            raw.execute("UPDATE records SET ciphertext_blob=? WHERE record_id=?",
                        (json.dumps(d, sort_keys=True, separators=(",", ":")
                                    ).encode("utf-8"), rid))
            raw.commit()
        self._expect_raises("F12 GCM detects ciphertext tamper",
                            Exception,
                            self.plat.records.decrypt_record, sa, rid)
        # Restore
        with sqlite3.connect(self.db_path) as raw:
            ct[0] ^= 0x01
            d["ciphertext"] = ct.hex()
            raw.execute("UPDATE records SET ciphertext_blob=? WHERE record_id=?",
                        (json.dumps(d, sort_keys=True, separators=(",", ":")
                                    ).encode("utf-8"), rid))
            raw.commit()

        # ---- F13: AAD (metadata) tamper detected by GCM -----------------
        with sqlite3.connect(self.db_path) as raw:
            md = raw.execute(
                "SELECT metadata_json FROM records WHERE record_id=?",
                (rid,)).fetchone()[0]
            tampered = md.replace(b"STUDY-001", b"STUDY-999")
            raw.execute("UPDATE records SET metadata_json=? WHERE record_id=?",
                        (tampered, rid))
            raw.commit()
        self._expect_raises("F13 GCM detects metadata (AAD) tamper",
                            Exception,
                            self.plat.records.decrypt_record, sa, rid)
        with sqlite3.connect(self.db_path) as raw:
            raw.execute("UPDATE records SET metadata_json=? WHERE record_id=?",
                        (md, rid))
            raw.commit()

        # ---- F14: PSS detects finding tamper ----------------------------
        with sqlite3.connect(self.db_path) as raw:
            blob = raw.execute(
                "SELECT ciphertext_blob FROM records WHERE record_id=?",
                (fid,)).fetchone()[0]
            tampered = bytearray(blob)
            tampered[10] ^= 0x01
            raw.execute("UPDATE records SET ciphertext_blob=? WHERE record_id=?",
                        (bytes(tampered), fid))
            raw.commit()
        ok, msg = self.plat.records.verify_record(sc, fid)
        self._assert("F14 PSS detects finding tamper", not ok, msg)
        with sqlite3.connect(self.db_path) as raw:
            raw.execute("UPDATE records SET ciphertext_blob=? WHERE record_id=?",
                        (blob, fid))
            raw.commit()

        # ---- F15: audit-chain deletion detected -------------------------
        ok, msg = self.plat.audit.verify_chain()
        self._assert("F15a audit chain valid before tamper", ok, msg)
        with sqlite3.connect(self.db_path) as raw:
            # Delete the third entry (an arbitrary middle row).
            raw.execute("DELETE FROM audit_log WHERE seq = "
                        "(SELECT MIN(seq)+2 FROM audit_log)")
            raw.commit()
        ok, msg = self.plat.audit.verify_chain()
        self._assert("F15b chain detects deletion", not ok, msg)

        # ---- F16: no plaintext PHI in DB --------------------------------
        db_bytes = Path(self.db_path).read_bytes()
        self._assert("F16 no plaintext PHI in DB file",
                     PATIENT_TEXT not in db_bytes,
                     "(scanned full DB file for the patient string)")

        # ---- F17: no plaintext password ---------------------------------
        with sqlite3.connect(self.db_path) as raw:
            digest = raw.execute("SELECT pw_digest FROM users WHERE user_id='alice'"
                                 ).fetchone()[0]
        self._assert("F17 password digest is not the plaintext",
                     b"Researcher#2026" not in digest and len(digest) == 32)

        # ---- F18: pubkey directory exposes only public material ---------
        pub = self.plat.auth.get_public_key("alice")
        self._assert("F18 pubkey directory returns only public material",
                     hasattr(pub, "public_numbers"))

        # ---- summary ----------------------------------------------------
        passes = sum(1 for r in self.results if r[0] == PASS)
        fails  = sum(1 for r in self.results if r[0] == FAIL)
        print()
        print("=" * 72)
        print(f"Tests: {len(self.results)}   Pass: {passes}   Fail: {fails}")
        print("=" * 72)
        return 0 if fails == 0 else 1


def test_suite(tmp_path):
    assert TestRunner(str(tmp_path / "scrcp_test.db")).run() == 0


def main(argv: list[str]) -> int:
    db = argv[1] if len(argv) > 1 else "/tmp/scrcp_test.db"
    try:
        return TestRunner(db).run()
    except Exception:
        traceback.print_exc()
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
