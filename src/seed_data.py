"""
seed_data.py
============

Populates the SCRCP database with a realistic demo dataset so a
reviewer sees a system handling a believable clinical-research workload
rather than three toy records.

Run with:
    python -m src.seed_data data/scrcp.db

What it creates
---------------
* 12 users across 4 institutions in 3 countries (UK, DE, NL),
  representing the cross-border consortium this platform is built for:
    - 4 clinicians (one per site, plus one extra at QMUL)
    - 6 researchers (with overlapping study memberships)
    - 2 auditors (one regulator, one ethics-board reviewer)

* 4 active studies covering different therapeutic areas:
    - STUDY-001  Type 2 Diabetes / HbA1c reduction
    - STUDY-002  Hypertension / ACE-inhibitor adherence
    - STUDY-003  Post-MI cardiac rehabilitation
    - STUDY-004  Long COVID respiratory function

* 60 encrypted patient records, ~15 per study, each with realistic
  fields (synthetic IDs, age band, diagnosis codes, lab values,
  meds, vitals, encounter notes). All data is obviously synthetic --
  patient IDs are PT_NNNNN, names are not used.

* 8 signed research findings linked to those studies (interim and
  final analyses).

* The audit log naturally fills with ~200 entries from the activity
  above, plus realistic edge cases (one denied access attempt by a
  researcher who isn't on a study's recipient list).

Idempotency: this script DELETES any existing data first, so re-running
gives you a fresh deterministic dataset every time. It uses
random.seed() so the same content is generated each run.

Why I built this
----------------
The point of test_scrcp.py is to PROVE the cryptographic properties
hold. The point of seed_data.py is different -- it's to SHOW the
system handling a realistic load so screenshots and demos look like a
real platform, not a toy. With only three records on screen, a
walkthrough of each role has nothing to demonstrate.
"""

from __future__ import annotations

import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .platform import Platform


# ---------------------------------------------------------------------------
# Users -- realistic consortium
# ---------------------------------------------------------------------------
# I deliberately use first-name-only IDs for the demo (alice/bob/carol
# stayed for backwards compatibility with the test suite). Real systems
# would use institutional UPNs. The institution string is embedded into
# their study assignments, not into the user record itself, since
# institution shouldn't grant any permissions on its own.

USERS = [
    # ---- Clinicians (upload patient data) ----
    ("alice",   "Researcher#2026", "researcher",  "UCL,           UK"),
    ("bob",     "Clinician#2026",  "clinician",   "UCL,           UK"),
    ("carol",   "Auditor#2026",    "auditor",     "Regulator,     EU"),
    # Extra users to make the demo richer:
    ("david",   "Clinician#2026",  "clinician",   "Charite,       DE"),
    ("emma",    "Clinician#2026",  "clinician",   "AMC,           NL"),
    ("frank",   "Clinician#2026",  "clinician",   "QMUL,          UK"),
    ("grace",   "Researcher#2026", "researcher",  "UCL,           UK"),
    ("hassan",  "Researcher#2026", "researcher",  "Charite,       DE"),
    ("ingrid",  "Researcher#2026", "researcher",  "AMC,           NL"),
    ("james",   "Researcher#2026", "researcher",  "QMUL,          UK"),
    ("kira",    "Researcher#2026", "researcher",  "UCL,           UK"),
    ("linus",   "Auditor#2026",    "auditor",     "Ethics board,  EU"),
]


# ---------------------------------------------------------------------------
# Studies -- four parallel studies, each with its researcher list
# ---------------------------------------------------------------------------

STUDIES = {
    "STUDY-001": {
        "title": "Type 2 Diabetes / HbA1c reduction",
        "lead":  "alice",
        "sites": ["bob", "david"],                  # clinicians who upload
        "team":  ["alice", "grace", "hassan"],       # researchers who decrypt
        "icd":   "E11",
    },
    "STUDY-002": {
        "title": "Hypertension / ACE-i adherence",
        "lead":  "grace",
        "sites": ["bob", "frank"],
        "team":  ["grace", "alice", "kira"],
        "icd":   "I10",
    },
    "STUDY-003": {
        "title": "Post-MI cardiac rehabilitation",
        "lead":  "hassan",
        "sites": ["david", "emma"],
        "team":  ["hassan", "ingrid", "alice"],
        "icd":   "I21",
    },
    "STUDY-004": {
        "title": "Long COVID respiratory function",
        "lead":  "ingrid",
        "sites": ["emma", "frank"],
        "team":  ["ingrid", "james", "kira"],
        "icd":   "U09",
    },
}


# ---------------------------------------------------------------------------
# Synthetic patient generators -- per study, plausible clinical content
# ---------------------------------------------------------------------------
# I avoid anything that looks like real PII. Patient IDs are PT_NNNNN
# (5-digit numerics), age is given as a 5-year band, and the labs are
# realistic ranges for the diagnosis. No names. No dates of birth.

SEX = ["M", "F"]
AGE_BANDS = ["35-39", "40-44", "45-49", "50-54", "55-59",
             "60-64", "65-69", "70-74", "75-79"]


def _make_patient_record(study: str, idx: int, rng: random.Random) -> bytes:
    """Build a realistic-ish patient summary for a given study."""
    pid = f"PT_{rng.randint(10000, 99999)}"
    sex = rng.choice(SEX)
    age = rng.choice(AGE_BANDS)
    site = rng.choice(["UCL", "Charite", "AMC", "QMUL"])

    if study == "STUDY-001":  # Diabetes
        hba1c_baseline = round(rng.uniform(7.2, 10.4), 1)
        hba1c_followup = round(hba1c_baseline - rng.uniform(0.2, 1.4), 1)
        bmi = round(rng.uniform(26.0, 38.5), 1)
        meds = rng.choice(["metformin 500mg BD",
                           "metformin 1000mg BD + sitagliptin 100mg OD",
                           "metformin 1000mg BD + empagliflozin 10mg OD",
                           "insulin glargine 24u nocte + metformin 1000mg BD"])
        body = (
            f"PATIENT {pid}  SITE {site}  SEX {sex}  AGE_BAND {age}\n"
            f"DIAGNOSIS  Type 2 Diabetes Mellitus (ICD-10 E11.9)\n"
            f"BASELINE   HbA1c {hba1c_baseline}%  BMI {bmi}\n"
            f"FOLLOW-UP  HbA1c {hba1c_followup}% (12 weeks)\n"
            f"MEDS       {meds}\n"
            f"NOTES      Adherence reported good. Hypoglycaemia 0 episodes.\n"
            f"           No DKA. eGFR >60. Annual retinopathy screen due.\n"
        )

    elif study == "STUDY-002":  # Hypertension
        sys_bp = rng.randint(132, 178)
        dia_bp = rng.randint(82, 108)
        sys_after = sys_bp - rng.randint(8, 26)
        dia_after = dia_bp - rng.randint(4, 14)
        adherence = rng.choice(["high (MMAS-8 >= 6)",
                                "moderate (MMAS-8 4-5)",
                                "low (MMAS-8 < 4)"])
        body = (
            f"PATIENT {pid}  SITE {site}  SEX {sex}  AGE_BAND {age}\n"
            f"DIAGNOSIS  Essential hypertension (ICD-10 I10)\n"
            f"BASELINE   BP {sys_bp}/{dia_bp} mmHg  HR {rng.randint(60, 92)}\n"
            f"FOLLOW-UP  BP {sys_after}/{dia_after} mmHg (8 weeks)\n"
            f"MEDS       ramipril 5mg OD"
            + (rng.choice([" + amlodipine 5mg OD", "", " + bendroflumethiazide 2.5mg OD"]))
            + "\n"
            f"ADHERENCE  {adherence}\n"
            f"NOTES      No syncope. eGFR stable. K+ within range.\n"
        )

    elif study == "STUDY-003":  # Post-MI rehab
        days_since = rng.randint(28, 180)
        ejection_fraction = rng.randint(38, 58)
        program = rng.choice(["12-week supervised",
                              "8-week home-based",
                              "12-week hybrid"])
        body = (
            f"PATIENT {pid}  SITE {site}  SEX {sex}  AGE_BAND {age}\n"
            f"DIAGNOSIS  Acute MI ICD-10 I21.4 ({days_since}d post-event)\n"
            f"INDEX      LV ejection fraction {ejection_fraction}%\n"
            f"REHAB      {program} cardiac rehabilitation\n"
            f"MEDS       atorvastatin 80mg OD, aspirin 75mg OD,\n"
            f"           bisoprolol 5mg OD, ramipril 5mg OD\n"
            f"6MWT       baseline {rng.randint(280, 410)}m,"
            f" follow-up {rng.randint(360, 520)}m\n"
            f"NOTES      No re-admission. Smoking status: ex-smoker.\n"
        )

    else:  # STUDY-004 Long COVID
        weeks_since = rng.randint(12, 64)
        fev1 = rng.randint(62, 96)
        symptoms = rng.choice(["fatigue, dyspnoea on exertion",
                               "fatigue, brain fog, palpitations",
                               "dyspnoea, post-exertional malaise",
                               "fatigue only"])
        body = (
            f"PATIENT {pid}  SITE {site}  SEX {sex}  AGE_BAND {age}\n"
            f"DIAGNOSIS  Post COVID-19 condition (ICD-10 U09.9)\n"
            f"ONSET      {weeks_since} weeks since acute infection\n"
            f"SPIROMETRY FEV1 {fev1}% predicted\n"
            f"SYMPTOMS   {symptoms}\n"
            f"INTERVENT  pulmonary rehab + paced activity\n"
            f"NOTES      No prior COPD/asthma. Vaccination 3 doses.\n"
            f"           SF-36 baseline mental {rng.randint(28, 52)},\n"
            f"           physical {rng.randint(30, 56)}\n"
        )

    return body.encode("utf-8")


# ---------------------------------------------------------------------------
# Findings -- the analytical outputs each study produces
# ---------------------------------------------------------------------------

FINDINGS = [
    ("STUDY-001", "Interim HbA1c reduction analysis (N=15)",
     "alice",
     "Mean HbA1c reduction 0.62% (SD 0.31) at 12 weeks across N=15 cohort.\n"
     "Sub-group: BMI>32 showed greater reduction (0.78% vs 0.51%, p=0.04).\n"
     "No serious adverse events. Recommend full-cohort analysis at week 24."),

    ("STUDY-001", "Final efficacy report -- HbA1c cohort (N=15)",
     "alice",
     "Cohort N=15 completed 24-week protocol. Mean HbA1c reduction 0.81%\n"
     "(95% CI 0.62-1.00). Empagliflozin arm out-performed sitagliptin\n"
     "arm by 0.24% (p=0.018). Recommendation: extend recruitment.\n"
     "Filed under EMA scientific advice tracker SAT-2026-114."),

    ("STUDY-002", "ACE-inhibitor adherence vs BP control",
     "grace",
     "High-adherence subgroup (MMAS-8 >=6) achieved BP reduction 18/10\n"
     "vs 8/4 in low-adherence group. Pharmacy refill data corroborates\n"
     "self-report MMAS scores (kappa=0.71). Recommend adherence-support\n"
     "co-intervention for next cohort."),

    ("STUDY-002", "Adverse event surveillance interim",
     "grace",
     "Across N=15, 2 episodes of mild hyperkalaemia (K+ 5.2-5.5),\n"
     "managed by dose adjustment. No syncope. No AKI. Continuation\n"
     "recommended with quarterly U&E monitoring."),

    ("STUDY-003", "Cardiac rehab adherence + 6MWT outcomes",
     "hassan",
     "Mean 6MWT improvement 122m (95% CI 88-156) across N=15 over\n"
     "12 weeks. Hybrid programme (in-person + home) showed parity\n"
     "with fully supervised arm. Cost-effectiveness modelling pending."),

    ("STUDY-003", "Health economics interim model",
     "hassan",
     "ICER for hybrid programme estimated at GBP 4,200/QALY against\n"
     "treatment as usual. Sensitivity analysis stable to +/-30% on\n"
     "cardiac re-admission costs. Manuscript in preparation."),

    ("STUDY-004", "Pulmonary rehab efficacy in Long COVID",
     "ingrid",
     "FEV1 improvement of 6-9 percentage points after 12 weeks of\n"
     "pulmonary rehab + paced activity in N=15 cohort. SF-36 physical\n"
     "domain improved 11 points (95% CI 7-15). Fatigue dimension\n"
     "responded slowest. Recommend mental-health screen at week 6."),

    ("STUDY-004", "Symptom-cluster phenotyping (preliminary)",
     "ingrid",
     "Three clusters identified by latent class analysis: fatigue-\n"
     "predominant (40%), dyspnoea-predominant (33%), and mixed (27%).\n"
     "Cluster membership predicted rehab response (p=0.012). Validation\n"
     "in independent cohort planned."),
]


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------

def _wipe(plat: Platform) -> None:
    """Delete records, audit entries, and users so we start clean.

    We don't drop the system_meta row holding the audit-log HMAC key, so
    the chain stays consistent across runs.
    """
    with plat.db._conn() as c:
        c.execute("DELETE FROM records")
        c.execute("DELETE FROM audit_log")
        c.execute("DELETE FROM users")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: python -m src.seed_data <db_path>")
        return 2

    plat = Platform.open(argv[1])
    print("=== SCRCP demo data seeding ===")
    print(f"DB: {Path(argv[1]).resolve()}")
    print()

    print("[1/5] wiping existing demo data ...")
    _wipe(plat)

    # ------- Users -----------------------------------------------------
    print("[2/5] creating 12 users across 4 institutions ...")
    for uid, pw, role, site in USERS:
        plat.auth.create_user(user_id=uid, password=pw, role=role,
                              consent_recorded=True)
    for uid, _, role, site in USERS:
        print(f"      {uid:<8} {role:<11} {site}")

    # ------- Sessions for the data uploads ----------------------------
    sessions = {uid: plat.auth.login(uid, pw) for uid, pw, _, _ in USERS}

    # ------- Patient records -------------------------------------------
    rng = random.Random(20260427)   # deterministic
    print()
    print("[3/5] uploading 60 encrypted patient records "
          "(~15 per study) ...")
    record_count = 0
    for study_id, study in STUDIES.items():
        team_recipients = study["team"]
        for i in range(15):
            uploader = rng.choice(study["sites"])
            sess = sessions[uploader]
            body = _make_patient_record(study_id, i, rng)
            plat.records.upload_patient_data(
                sess, plaintext=body,
                recipients=team_recipients,
                study_id=study_id)
            record_count += 1
        print(f"      {study_id}  {study['title']:<42} "
              f"15 records uploaded")

    # ------- Findings --------------------------------------------------
    print()
    print(f"[4/5] publishing {len(FINDINGS)} signed research findings ...")
    for study_id, title, author, body in FINDINGS:
        sess = sessions[author]
        recipients = STUDIES[study_id]["team"] + ["carol", "linus"]
        plat.records.publish_finding(
            sess, plaintext=body.encode("utf-8"),
            recipients=recipients,
            study_id=study_id, finding_title=title)
        print(f"      {study_id}  {title}")

    # ------- A realistic denial event ----------------------------------
    # james is on STUDY-004's team but NOT STUDY-001. Have him try to
    # peek at a STUDY-001 record so the audit log shows a denial event.
    print()
    print("[5/5] simulating one realistic denied access (audit drama) ...")
    study1_records = [r for r in plat.db.list_records()
                      if r["record_type"] == "patient_data"]
    target = next(r for r in study1_records
                  if "STUDY-001" in str(r.get("metadata_json", b"")
                                        or plat.db.get_record(r["record_id"])
                                            ["metadata_json"]))
    try:
        plat.records.decrypt_record(sessions["james"], target["record_id"])
    except PermissionError as e:
        print(f"      james tried -> denied: {e}")

    # ------- Summary ---------------------------------------------------
    audit = plat.db.list_audit()
    records = plat.db.list_records()
    print()
    print("=" * 60)
    print("Seed complete.")
    print(f"  Users:           {len(plat.db.list_users())}")
    print(f"  Records total:   {len(records)}")
    print(f"    patient data:  {sum(1 for r in records if r['record_type'] == 'patient_data')}")
    print(f"    findings:      {sum(1 for r in records if r['record_type'] == 'research_finding')}")
    print(f"  Audit entries:   {len(audit)}")
    print("=" * 60)
    print()
    print("Test login credentials (same as setup_demo.py):")
    print("  alice  / Researcher#2026   (researcher, on multiple studies)")
    print("  bob    / Clinician#2026    (clinician,  UCL site)")
    print("  carol  / Auditor#2026      (auditor,    EU regulator)")
    print()
    print("Other accounts (same passwords as their role):")
    print("  david, emma, frank        (clinicians)")
    print("  grace, hassan, ingrid,")
    print("  james, kira               (researchers)")
    print("  linus                     (auditor, ethics board)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
