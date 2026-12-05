"""
cli.py
======

Interactive command-line interface for SCRCP.

Run with:
    python -m src.cli /path/to/scrcp.db

This is the lightweight option for when system load is high or when a
sysadmin wants to script verifications. It mirrors the GUI feature for
feature -- both are thin shells over the same Platform object, so they
share the same audited cryptographic APIs.

UX rules I tried to follow (human factors first):
    1. Active role visible at the top of every menu (role banner).
    2. Login errors are uniform "invalid credentials" -- no leaking
       whether the user ID exists.
    3. Outcomes are tagged with coloured prefixes:
         [ OK ]   succeeded
         [DENY]   correctly refused by policy
         [FAIL]   cryptographic check failed
    4. Passwords read with getpass() so they never echo to the screen.
    5. Failure messages are intentionally vague -- e.g. "cryptographic
       verification failed" rather than "GCM tag mismatch at offset 12"
       -- to avoid building an oracle for an attacker.
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

from . import crypto_suite
from .platform import Platform
from .term import (
    bold, dim, primary, success, warn, danger, role,
    tag_ok, tag_fail, tag_deny,
    title_banner, role_banner, menu_header, section_break, prompt,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ask(label: str, *, password: bool = False) -> str:
    """Render a styled prompt and read one line of input."""
    if password:
        return getpass.getpass(prompt(label) + " ")
    return input(prompt(label) + " ").strip()


def _list_table(rows, columns) -> None:
    """Tiny fixed-width table printer.

    columns is [(field_name, header, width), ...]
    """
    header = "  " + "  ".join(bold(h.ljust(w)) for _, h, w in columns)
    print(header)
    print("  " + "  ".join(dim("-" * w) for _, _, w in columns))
    for r in rows:
        cells = []
        for f, _, w in columns:
            try:
                v = r[f]
            except (KeyError, IndexError):
                v = None
            cells.append(str(v if v is not None else "-").ljust(w))
        print("  " + "  ".join(cells))


def _safe(fn, *a, **kw):
    """Run fn, catching the sorts of errors the menus need to handle.

    Returns (ok, result_or_(kind, message)).
    """
    try:
        return True, fn(*a, **kw)
    except PermissionError as e:
        return False, ("DENY", str(e))
    except FileNotFoundError as e:
        return False, ("FAIL", f"not found: {e}")
    except Exception:
        # Generic crypto failure (InvalidTag, InvalidSignature, ...).
        # Don't expose the exception type -- could be useful to an attacker.
        return False, ("FAIL", "cryptographic verification failed")


def _print_failure(outcome) -> None:
    kind, detail = outcome
    if kind == "DENY":
        print(f"{tag_deny()}  {detail}")
    else:
        print(f"{tag_fail()}  {detail}")


# ---------------------------------------------------------------------------
# Researcher menu
# ---------------------------------------------------------------------------

def menu_researcher(plat: Platform, sess) -> None:
    while True:
        print(role_banner(sess.user_id, sess.role))
        print(menu_header("Researcher actions"))
        print(f"  {primary('1')}  Decrypt a record I am authorised to read")
        print(f"  {primary('2')}  Publish a signed research finding")
        print(f"  {primary('3')}  List all records")
        print(f"  {primary('q')}  Logout")
        choice = _ask("choose").lower()

        if choice == "1":
            rid = _ask("record id")
            ok, val = _safe(plat.records.decrypt_record, sess, rid)
            if ok:
                print(f"{tag_ok()}  decrypted {len(val)} bytes:")
                print(dim("    | ") + val.decode("utf-8", errors="replace"))
            else:
                _print_failure(val)

        elif choice == "2":
            study  = _ask("study id")
            title  = _ask("finding title")
            body   = _ask("finding body (one line)")
            recips = [r.strip() for r in
                      _ask("authorised recipients (comma-separated)").split(",")
                      if r.strip()]
            ok, val = _safe(plat.records.publish_finding, sess,
                            plaintext=body.encode("utf-8"),
                            recipients=recips,
                            study_id=study,
                            finding_title=title)
            if ok:
                print(f"{tag_ok()}  published finding {bold(val)}")
                print(dim("        signed "
                          f"{crypto_suite.for_key(sess.private_key).sign_label}"))
            else:
                _print_failure(val)

        elif choice == "3":
            _list_table(plat.db.list_records(), [
                ("record_id",   "record id", 22),
                ("record_type", "type",      18),
                ("owner_id",    "owner",     12),
                ("signer_id",   "signer",    12),
            ])

        elif choice == "q":
            return
        else:
            print(f"{tag_fail()}  unknown choice")


# ---------------------------------------------------------------------------
# Clinician menu
# ---------------------------------------------------------------------------

def menu_clinician(plat: Platform, sess) -> None:
    while True:
        print(role_banner(sess.user_id, sess.role))
        print(menu_header("Clinician actions"))
        print(f"  {primary('1')}  Upload encrypted patient dataset")
        print(f"  {primary('2')}  Retrieve a record I uploaded")
        print(f"  {primary('3')}  List all records")
        print(f"  {primary('q')}  Logout")
        choice = _ask("choose").lower()

        if choice == "1":
            study  = _ask("study id")
            data   = _ask("patient data (one line of demo text)")
            recips = [r.strip() for r in
                      _ask("authorised recipients (comma-separated)").split(",")
                      if r.strip()]
            ok, val = _safe(plat.records.upload_patient_data, sess,
                            plaintext=data.encode("utf-8"),
                            recipients=recips, study_id=study)
            if ok:
                print(f"{tag_ok()}  uploaded {bold(val)} encrypted under "
                      f"AES-256-GCM,")
                print(dim(f"        DEK wrapped to {len(recips)+1} "
                          "recipient(s), each in its own key suite"))
            else:
                _print_failure(val)

        elif choice == "2":
            rid = _ask("record id")
            ok, val = _safe(plat.records.decrypt_record, sess, rid)
            if ok:
                print(f"{tag_ok()}  retrieved:")
                print(dim("    | ") + val.decode("utf-8", errors="replace"))
            else:
                _print_failure(val)

        elif choice == "3":
            _list_table(plat.db.list_records(), [
                ("record_id",   "record id", 22),
                ("record_type", "type",      18),
                ("owner_id",    "owner",     12),
            ])

        elif choice == "q":
            return
        else:
            print(f"{tag_fail()}  unknown choice")


# ---------------------------------------------------------------------------
# Auditor menu
# ---------------------------------------------------------------------------

def menu_auditor(plat: Platform, sess) -> None:
    while True:
        print(role_banner(sess.user_id, sess.role))
        print(menu_header("Auditor actions"))
        print(f"  {primary('1')}  Verify a record's signature & integrity")
        print(f"  {primary('2')}  Verify the audit-log HMAC chain")
        print(f"  {primary('3')}  Show the audit log")
        print(f"  {primary('4')}  List all users")
        print(f"  {primary('q')}  Logout")
        choice = _ask("choose").lower()

        if choice == "1":
            rid = _ask("record id")
            ok, val = _safe(plat.records.verify_record, sess, rid)
            if ok:
                verified, msg = val
                tag = tag_ok() if verified else tag_fail()
                print(f"{tag}  {msg}")
            else:
                _print_failure(val)

        elif choice == "2":
            ok, msg = plat.audit.verify_chain()
            tag = tag_ok() if ok else tag_fail()
            print(f"{tag}  {msg}")

        elif choice == "3":
            entries = plat.db.list_audit()
            print(dim(f"  showing last {min(len(entries), 12)} of "
                      f"{len(entries)} entries"))
            print()
            outcome_colour = {"success": success, "denied": warn,
                              "failure": danger}
            for e in entries[-12:]:
                col = outcome_colour.get(e["outcome"], dim)
                print(f"  #{e['seq']:<3} {dim(e['ts'])}  "
                      f"{(e['actor_id'] or '-'):<8}  "
                      f"{e['action']:<22}  "
                      f"{col(e['outcome']):<8}  "
                      f"{dim(e['resource'] or '')}")

        elif choice == "4":
            _list_table(plat.db.list_users(), [
                ("user_id",          "user",     12),
                ("role",             "role",     12),
                ("created_at",       "created",  22),
                ("consent_recorded", "consent",   8),
            ])

        elif choice == "q":
            return
        else:
            print(f"{tag_fail()}  unknown choice")


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

_MENUS = {
    "researcher": menu_researcher,
    "clinician":  menu_clinician,
    "auditor":    menu_auditor,
}


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: python -m src.cli <db_path>")
        return 2

    plat = Platform.open(argv[1])

    print(title_banner())
    print(dim(f"  database : {Path(argv[1]).resolve()}"))
    print(dim("  type 'q' as user id at the prompt to quit\n"))

    while True:
        print(section_break())
        user_id = _ask("user id")
        if user_id.lower() == "q":
            print(dim("\nbye."))
            return 0
        password = _ask("password", password=True)

        try:
            sess = plat.auth.login(user_id, password)
        except PermissionError:
            print(f"{tag_fail()}  invalid credentials")
            continue

        print(f"{tag_ok()}  logged in as {bold(sess.user_id)} "
              f"(role={role(sess.role)})")

        menu = _MENUS.get(sess.role)
        if menu is None:
            print(f"{tag_fail()}  unknown role: {sess.role}")
            continue
        menu(plat, sess)
        print(f"{tag_ok()}  logged out {sess.user_id}\n")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
