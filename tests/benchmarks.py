"""
benchmarks.py
=============

Measure wall-clock cost and sizes of each cryptographic operation in SCRCP,
for both key suites (legacy RSA-4096 and hybrid ML-KEM/ML-DSA).

    python -m tests.benchmarks

Writes docs/benchmarks.txt (readable) and results/benchmarks.json (the
numbers the README quotes).

Methodology:
    - Each operation runs once as a warm-up, then 50 timed trials.
    - Median is reported (more stable than mean against scheduling jitter).
    - Keypair generation and scrypt use fewer trials because they are slow.
    - 10 KB record size is realistic for a single patient summary.
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

import cryptography
from cryptography.hazmat.backends.openssl import backend

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import crypto_suite                               # noqa: E402
from src import crypto_utils as cu                         # noqa: E402

OUT_TXT = ROOT / "docs" / "benchmarks.txt"
OUT_JSON = ROOT / "results" / "benchmarks.json"

TRIALS = 50
RECORD_BYTES = 10_000


def _bench(fn, n=TRIALS):
    fn()  # warm up
    samples = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t) * 1000.0)
    return {"median_ms": round(statistics.median(samples), 3),
            "stdev_ms": round(statistics.stdev(samples), 3), "trials": n}


def bench_suite(suite: crypto_suite.Suite, pt: bytes, aad: bytes) -> dict:
    priv = suite.generate()
    pub = priv.public_key()
    dek = cu.random_dek()
    wrapped = suite.wrap(pub, dek)
    msg = cu.sha256(pt + aad)
    sig = suite.sign(priv, msg)
    env = cu.aes_gcm_encrypt(dek, pt, aad)

    def upload():
        d = cu.random_dek()
        cu.aes_gcm_encrypt(d, pt, aad)
        suite.wrap(pub, d)
        suite.wrap(pub, d)

    def retrieve():
        cu.aes_gcm_decrypt(suite.unwrap(priv, wrapped), env)

    ops = {
        "keypair generation": _bench(suite.generate, n=5 if suite is crypto_suite.RSA4096 else 50),
        "wrap DEK": _bench(lambda: suite.wrap(pub, dek)),
        "unwrap DEK": _bench(lambda: suite.unwrap(priv, wrapped)),
        "sign finding": _bench(lambda: suite.sign(priv, msg)),
        "verify finding": _bench(lambda: suite.verify(pub, sig, msg)),
        "end-to-end upload (10 KB, 2 recipients)": _bench(upload),
        "end-to-end retrieve (10 KB)": _bench(retrieve),
    }
    sizes = {
        "public key stored (bytes)": len(suite.dump_public(pub)),
        "wrapped DEK per recipient (bytes)": len(wrapped),
        "signature (bytes)": len(sig),
    }
    return {"suite": suite.name, "wrap": suite.wrap_label, "sign": suite.sign_label,
            "ops": ops, "sizes": sizes}


def main() -> int:
    pt = os.urandom(RECORD_BYTES)
    aad = b"study=STUDY-001|class=Art9"
    key = cu.random_dek()
    env = cu.aes_gcm_encrypt(key, pt, aad)
    shared = {
        "AES-256-GCM encrypt (10 KB)": _bench(lambda: cu.aes_gcm_encrypt(key, pt, aad)),
        "AES-256-GCM decrypt (10 KB)": _bench(lambda: cu.aes_gcm_decrypt(key, env)),
        "HMAC-SHA-256 (256-byte audit entry)": _bench(
            lambda: cu.hmac_sha256(os.urandom(32), os.urandom(256)), n=200),
        "scrypt password hash (N=2^15)": _bench(lambda: cu.hash_password("Pw#2026"), n=10),
    }
    suites = [bench_suite(s, pt, aad) for s in (crypto_suite.RSA4096, crypto_suite.HYBRID_PQ)]
    out = {
        "machine": {"python": sys.version.split()[0], "cryptography": cryptography.__version__,
                    "openssl": backend.openssl_version_text(), "cpu": platform.processor() or platform.machine(),
                    "system": platform.platform()},
        "record_bytes": RECORD_BYTES,
        "shared": shared,
        "suites": suites,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(out, indent=2) + "\n")

    rsa, pq = suites
    lines = [f"SCRCP benchmarks, median of {TRIALS} trials unless noted. "
             f"Python {out['machine']['python']}, cryptography {out['machine']['cryptography']}, "
             f"{out['machine']['openssl']}", "",
             f"  {'operation':<42}  {'RSA-4096 (ms)':>14}  {'hybrid PQ (ms)':>15}",
             f"  {'-'*42}  {'-'*14}  {'-'*15}"]
    for op in rsa["ops"]:
        lines.append(f"  {op:<42}  {rsa['ops'][op]['median_ms']:>14.3f}  {pq['ops'][op]['median_ms']:>15.3f}")
    lines += ["", f"  {'size':<42}  {'RSA-4096':>14}  {'hybrid PQ':>15}", f"  {'-'*42}  {'-'*14}  {'-'*15}"]
    for k in rsa["sizes"]:
        lines.append(f"  {k:<42}  {rsa['sizes'][k]:>14}  {pq['sizes'][k]:>15}")
    lines += ["", "  shared (same in both suites)"]
    for k, v in shared.items():
        lines.append(f"  {k:<42}  {v['median_ms']:>14.3f}")
    text = "\n".join(lines) + "\n"
    OUT_TXT.write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
