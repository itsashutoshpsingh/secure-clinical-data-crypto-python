"""
benchmarks.py
=============

Measure wall-clock cost of each cryptographic primitive used in SCRCP.
Numbers feed the benchmark table in the README.

    python -m tests.benchmarks

Methodology:
    - Each operation runs once as a warm-up, then 50 timed trials.
    - Median is reported (more stable than mean against scheduling jitter).
    - RSA keypair generation uses fewer trials because it dominates time.
    - 10 KB record size is realistic for a single patient summary.
"""

from __future__ import annotations

import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import crypto_utils as cu                         # noqa: E402

OUT = ROOT / "docs" / "benchmarks.txt"
OUT.parent.mkdir(parents=True, exist_ok=True)

TRIALS = 50
RECORD_BYTES = 10_000


def _bench(label, fn, n=TRIALS):
    fn()  # warm up
    samples = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t) * 1000.0)
    return label, statistics.median(samples), statistics.stdev(samples)


def main() -> int:
    print(f"SCRCP cryptographic benchmarks  -  {TRIALS} trials each")
    print(f"Record size: {RECORD_BYTES} bytes")
    print(f"Python: {sys.version.split()[0]}")
    print("=" * 72)

    results = []

    key = cu.random_dek()
    pt = os.urandom(RECORD_BYTES)
    aad = b"study=STUDY-001|class=Art9"

    # AES-GCM
    results.append(_bench("AES-256-GCM encrypt (10 KB)",
                          lambda: cu.aes_gcm_encrypt(key, pt, aad)))
    env = cu.aes_gcm_encrypt(key, pt, aad)
    results.append(_bench("AES-256-GCM decrypt (10 KB)",
                          lambda: cu.aes_gcm_decrypt(key, env)))

    # RSA-OAEP
    priv = cu.generate_rsa_keypair()
    pub = priv.public_key()
    results.append(_bench("RSA-OAEP-4096 wrap DEK",
                          lambda: cu.rsa_oaep_encrypt(pub, key)))
    wrapped = cu.rsa_oaep_encrypt(pub, key)
    results.append(_bench("RSA-OAEP-4096 unwrap DEK",
                          lambda: cu.rsa_oaep_decrypt(priv, wrapped)))

    # RSA-PSS
    msg = cu.sha256(pt + aad)
    results.append(_bench("RSA-PSS-4096 sign (SHA-256)",
                          lambda: cu.rsa_pss_sign(priv, msg)))
    sig = cu.rsa_pss_sign(priv, msg)
    results.append(_bench("RSA-PSS-4096 verify",
                          lambda: cu.rsa_pss_verify(pub, sig, msg)))

    # scrypt -- intentionally slow, fewer trials
    results.append(_bench("scrypt password hash (N=2^15)",
                          lambda: cu.hash_password("ResearcherPassword#2026"),
                          n=10))

    # HMAC
    hmac_key = os.urandom(32)
    hmac_data = os.urandom(256)
    results.append(_bench("HMAC-SHA-256 (256-byte audit entry)",
                          lambda: cu.hmac_sha256(hmac_key, hmac_data),
                          n=200))

    # Keypair gen
    print("(generating 5 RSA-4096 keypairs ...)")
    results.append(_bench("RSA-4096 keypair generation",
                          lambda: cu.generate_rsa_keypair(),
                          n=5))

    # End-to-end ops
    def upload():
        d = cu.random_dek()
        e = cu.aes_gcm_encrypt(d, pt, aad)
        cu.rsa_oaep_encrypt(pub, d)
        cu.rsa_oaep_encrypt(pub, d)
    results.append(_bench("end-to-end upload (10 KB, 2 recipients)", upload))

    d_fixed = cu.random_dek()
    env_full = cu.aes_gcm_encrypt(d_fixed, pt, aad)
    wrapped_d = cu.rsa_oaep_encrypt(pub, d_fixed)
    def retrieve():
        d2 = cu.rsa_oaep_decrypt(priv, wrapped_d)
        cu.aes_gcm_decrypt(d2, env_full)
    results.append(_bench("end-to-end retrieve (10 KB)", retrieve))

    # Output
    lines = [
        f"SCRCP cryptographic benchmarks  -  {TRIALS} trials each "
        f"(median values; smaller is faster)",
        f"Record size: {RECORD_BYTES} bytes  -  Python: {sys.version.split()[0]}",
        "",
        f"  {'operation':<48}  {'median (ms)':>12}  {'std dev':>10}",
        f"  {'-'*48}  {'-'*12}  {'-'*10}",
    ]
    for label, median, std in results:
        lines.append(f"  {label:<48}  {median:>12.3f}  {std:>10.3f}")
    text = "\n".join(lines) + "\n"
    OUT.write_text(text)
    print(text)
    print(f"benchmarks written to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
