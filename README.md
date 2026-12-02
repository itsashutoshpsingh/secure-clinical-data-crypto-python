# Secure Clinical Research Platform: Applied Cryptography in Python

SCRCP, the Secure Clinical Research Collaboration Platform.

All 21 functional and security checks pass, and all 10 attack attempts in the suite are refused or detected.

**Live page:** https://itsashutoshpsingh.github.io/portfolio/live/secure-clinical-data-crypto-python/

![Animated walkthrough of the live page](media/demo.webp)

## How it works

```mermaid
flowchart LR
  L["Login<br/>scrypt password hash"] --> R{"RBAC<br/>deny by default"}
  R -->|allowed| E["Encrypt record<br/>AES-256-GCM"]
  E --> W["Wrap data key<br/>RSA-4096 OAEP"]
  W --> S["Sign<br/>RSA-PSS"]
  S --> DB[("SQLite store")]
  R -->|denied| AU
  DB --> AU["Audit log<br/>HMAC-SHA-256 chain"]
  AU --> V["Verify chain<br/>tampering breaks it"]
```

## Screenshots

<p><img src="media/desktop.png" alt="Desktop view" width="70%"> <img src="media/phone.png" alt="Phone view" width="24%"></p>


## What it is

A Python platform for sharing patient data across research sites. There are three roles:

- A **clinician** encrypts a patient record to named researchers.
- A **researcher** on that list decrypts it, then publishes a signed finding.
- An **auditor** verifies signatures and a tamper-evident audit log. No data key is ever wrapped to an auditor, so the auditor cannot decrypt anything, even if the access policy is bypassed.

The database only ever holds ciphertext, salted password digests, wrapped keys and chained MACs. It has a command-line interface (`src/cli.py`) and a Tkinter GUI (`src/gui.py`). Both call the same `Platform` object.

## Threat model, in brief

The attacker can read and write the database. They must not learn plaintext, forge a finding, or delete an audit entry unnoticed. Each threat is met by a policy gate (role-based access control) and a cryptographic gate.

| Threat | Control | Test |
|---|---|---|
| Read patient data from the database or a backup | AES-256-GCM, a fresh key per record, wrapped only to recipients | F16 |
| Change a record's ciphertext or metadata | GCM tag covers ciphertext and metadata (AAD) | F12, F13 |
| Forge a finding | RSA-PSS signature, checked against the signer's public key | F14 |
| Deny signing a finding | Only the signer's private key can make the signature | F6, F7 |
| Find valid user IDs by timing logins | scrypt runs for unknown users too; one error message | F2, F3 |
| Delete audit entries to hide misuse | HMAC-SHA-256 chain over the log | F15 |
| Clinician publishes, auditor decrypts | Deny-by-default roles, and no key for auditors | F8 to F11 |

## Crypto choices and why

| Job | Choice | Why |
|---|---|---|
| Encrypt records | AES-256-GCM, 12-byte nonce, metadata as AAD | Encryption and integrity in one step. The AAD binds a record to its study. AES is hardware-accelerated on most servers. |
| Wrap data keys | RSA-4096, OAEP with SHA-256 | IND-CCA2 secure. PKCS#1 v1.5 has a long history of Bleichenbacher-style breaks. RSA is still common in health-sector PKI. |
| Sign findings | RSA-PSS with SHA-256, over SHA-256(ciphertext ‖ metadata) | Randomised padding with a security proof. Auditors verify without decrypting. |
| Store passwords | scrypt, N=2^15, r=8, p=1, 16-byte salt | Memory-hard, so GPU guessing is costly. The same password encrypts the user's private key at rest. |
| Audit log | HMAC-SHA-256; each entry covers SHA-256 of the previous HMAC | A deleted or edited row breaks the chain. Cheaper than an RSA signature per entry. |
| Access control | One permission table, deny by default | The whole policy fits on one screen. Unknown roles and actions fail closed. |

MD5, SHA-1, RC4, ECB mode and PKCS#1 v1.5 padding are not used.

## Test results

`python -m tests.test_scrcp /tmp/scrcp_test.db` on Python 3.12.3 with cryptography 51.0.0:

```
[ PASS ] F1a researcher login
[ PASS ] F1b clinician login
[ PASS ] F1c auditor login
[ PASS ] F2 wrong password rejected  -- raised PermissionError: Invalid credentials
[ PASS ] F3 unknown user rejected  -- raised PermissionError: Invalid credentials
[ PASS ] F4 record persisted
[ PASS ] F5 authorised decrypt yields original
[ PASS ] F6 finding signed
[ PASS ] F7 auditor verifies signature  -- Signature valid. Signed by 'alice' (RSA-PSS / SHA-256)
[ PASS ] F8 researcher cannot upload PHI  -- raised PermissionError: Role 'researcher' is not authorised for action 'upload_patient_data'
[ PASS ] F9 clinician cannot publish finding  -- raised PermissionError: Role 'clinician' is not authorised for action 'publish_finding'
[ PASS ] F10 auditor cannot decrypt  -- raised PermissionError: Role 'auditor' is not authorised for action 'decrypt_research_data'
[ PASS ] F11 non-recipient researcher cannot decrypt  -- raised PermissionError: You are not an authorised recipient of this record
[ PASS ] F12 GCM detects ciphertext tamper  -- raised InvalidTag:
[ PASS ] F13 GCM detects metadata (AAD) tamper  -- raised InvalidTag:
[ PASS ] F14 PSS detects finding tamper  -- Signature INVALID -- record may be forged or tampered with
[ PASS ] F15a audit chain valid before tamper  -- Audit log OK (18 entries verified)
[ PASS ] F15b chain detects deletion  -- Chain broken at seq=4 (action=create_user)
[ PASS ] F16 no plaintext PHI in DB file  -- (scanned full DB file for the patient string)
[ PASS ] F17 password digest is not the plaintext
[ PASS ] F18 pubkey directory returns only public material

Tests: 21   Pass: 21   Fail: 0
```

The 10 attack attempts are F2, F3, F8 to F14 and F15b.

`python -m pytest -q` gives `3 passed`: the 21-check runner as one test, plus two tests that check the audit-chain vector in `tests/audit_chain_vector.json` against `src/audit_log.py`. `node --test tests/chain.test.mjs` gives 4 passing tests: the browser demo produces the same HMACs as the Python code, byte for byte, and breaks at the same entries.

### Benchmarks

From the original benchmark run, median of 50 trials (`python -m tests.benchmarks`). Your machine will differ.

| Operation | Median (ms) |
|---|---|
| AES-256-GCM encrypt (10 KB) | 0.008 |
| AES-256-GCM decrypt (10 KB) | 0.003 |
| RSA-OAEP-4096 wrap DEK | 0.103 |
| RSA-OAEP-4096 unwrap DEK | 2.036 |
| RSA-PSS-4096 sign (SHA-256) | 2.101 |
| RSA-PSS-4096 verify | 0.089 |
| HMAC-SHA-256 (audit entry) | 0.002 |
| scrypt password hash (N=2^15) | 113.286 |
| RSA-4096 keypair generation | 748.337 |
| End-to-end upload (10 KB, 2 recipients) | 0.221 |
| End-to-end retrieve (10 KB) | 2.137 |

Wrapping is cheap and unwrapping is about 20 times dearer, which suits one clinician sending to many readers.

## How to run

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python -m pytest -q                                # tests
python -m tests.test_scrcp /tmp/scrcp_test.db      # the 21-check runner
node --test tests/chain.test.mjs                   # browser demo logic

python -m src.setup_demo data/scrcp.db             # alice, bob, carol
python -m src.cli data/scrcp.db                    # command line
python -m src.gui data/scrcp.db                    # GUI, needs Tkinter
python -m src.seed_data data/scrcp.db              # larger synthetic dataset
```

**Demo credentials only:** `alice` / `Researcher#2026`, `bob` / `Clinician#2026`, `carol` / `Auditor#2026`. They are hard-coded in `src/setup_demo.py` so the demo is repeatable. Never use them anywhere else.

`src/seed_data.py` builds 12 users at 4 sites in 3 countries, 4 studies, 60 encrypted records and 8 signed findings. All of it is synthetic: patient IDs look like `PT_NNNNN` and there are no names.

The project page is `docs/index.html`. It is one static file with self-hosted Carlito, no libraries and no CDNs. `docs/chain.js` holds the demo logic.

## Limits

- **The audit key sits in the same database.** It is in `system_meta`. Anyone who can read it and write the log can rebuild a valid chain. In production it belongs in a KMS or HSM.
- **Truncating the end of the log is not detected.** The chain checks each link, but nothing records where the log should end. Deleting the most recent rows leaves a chain that verifies. An external anchor, such as a signed tail hash, would fix this.
- **The verifier stops at the first break.** It does not say whether later rows were touched.
- **Patient uploads are not signed.** The GCM tag proves integrity, but not which clinician wrote the record. Only findings carry signatures.
- **RSA is not post-quantum.** See the 2026 update.
- **PSS salt length.** The CLI message says "salt=hash length", but the code uses `PSS.MAX_LENGTH`. Both are secure; the message is wrong.
- **scrypt, not Argon2id.** Argon2id is the first choice of the OWASP password guidance. When this was built, scrypt was used to stay within the `cryptography` package. That package now ships Argon2id (checked in 51.0.0), so this is an easy upgrade.
- **No network layer.** Everything runs locally on one SQLite file. A deployment would put TLS and real identity, such as institutional single sign-on, in front.
- **Keys in memory.** A logged-in user's private key stays in process memory for the session.
- **Login timing is only roughly constant.** Unknown users still pay for one scrypt run, but other code paths differ.

## 2026 update

Sources accessed 2 December 2026.

1. **NIST post-quantum standards.** On 13 August 2024 NIST published FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), and urged administrators to start integrating them immediately. Here, RSA-OAEP-4096 wraps every data key and RSA-PSS signs every finding; both fall to a large quantum computer. The upgrade path is a hybrid key wrap (ML-KEM plus a classical scheme) and an ML-DSA signature beside RSA-PSS. AES-256-GCM, SHA-256, HMAC and scrypt can stay. Source: https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards
2. **NCSC migration timeline.** The UK NCSC set three dates: discovery and a migration plan by 2028, highest-priority migrations by 2031, and full migration to post-quantum cryptography by 2035. For this platform, the key wrap and the signatures are the inventory. Source: https://www.ncsc.gov.uk/guidance/pqc-migration-timelines
3. **NHS toolkit follows the CAF.** The NHS Data Security and Protection Toolkit changed in September 2024 for trusts, integrated care boards and arm's length bodies. It is now aligned with the NCSC Cyber Assessment Framework and judged on outcomes with evidence. Tests such as F16 and a verifiable audit chain are that kind of evidence. Source: https://digital.nhs.uk/cyber-and-data-security/guidance-and-resources/caf-aligned-dspt-guidance/audit-guides/for-organisations/cyber-assessment-framework-caf-aligned-data-security-and-protection-toolkit-dspt
4. **Synnovis ransomware, 2024.** On 3 June 2024 Synnovis, a pathology provider to NHS organisations, was hit by ransomware. On 20 June the attackers published data files they had stolen. Per-record encryption with per-user keys answers the theft: a copied database here yields ciphertext only. It does not answer the outage, and it only holds while user passwords and the audit key stay safe. Source: https://www.england.nhs.uk/synnovis-cyber-incident/

## Layout

```
src/            platform code: crypto_utils, database, roles, auth, records, audit_log, platform, cli, gui
tests/          test_scrcp.py (21 checks), test_audit_vector.py, chain.test.mjs, benchmarks.py
docs/           project page, chain.js, transcripts/, screenshots/, fonts/
results/        summary.json
```

## Licence

MIT, Ashutosh Pal Singh. Carlito font under the SIL Open Font License (`docs/fonts/LICENSE-carlito.txt`).
