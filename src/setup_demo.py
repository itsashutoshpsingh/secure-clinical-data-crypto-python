"""
setup_demo.py
=============

Provisions a fresh database with one account per role:
    alice  / Researcher#2026   (researcher)
    bob    / Clinician#2026    (clinician)
    carol  / Auditor#2026      (auditor)

Run with:
    python -m src.setup_demo data/scrcp.db

Idempotent -- existing accounts are left alone.
"""

from __future__ import annotations

import sys

from .platform import Platform


# Fixed list so the demo is reproducible. Real systems wouldn't hard-code
# passwords like this; this is purely for demo convenience.
TEST_ACCOUNTS = [
    ("alice", "Researcher#2026", "researcher"),
    ("bob",   "Clinician#2026",  "clinician"),
    ("carol", "Auditor#2026",    "auditor"),
]


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: python -m src.setup_demo <db_path>")
        return 2

    plat = Platform.open(argv[1])

    created, skipped = [], []
    for uid, pw, r in TEST_ACCOUNTS:
        if plat.db.get_user(uid) is not None:
            skipped.append(uid)
            continue
        plat.auth.create_user(user_id=uid, password=pw, role=r,
                              consent_recorded=True)
        created.append(uid)

    print("=== Test account provisioning ===")
    for uid, pw, r in TEST_ACCOUNTS:
        status = "CREATED" if uid in created else "EXISTS"
        print(f"  [{status:<7}] {uid:<8} role={r:<11} pw={pw}")
    if created:
        print()
        print("Audit entries from setup:")
        for e in plat.db.list_audit()[-len(created):]:
            print(f"  #{e['seq']:<3} {e['ts']} {e['action']} {e['resource']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
