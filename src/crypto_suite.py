"""
crypto_suite.py
===============

The crypto-agility layer. The rest of the platform never names an
asymmetric algorithm: it asks this module for "the suite of this key" and
calls wrap / unwrap / sign / verify on it.

Two suites exist:

    hybrid-pq-v1  ML-KEM-768 + X25519 key wrap, ML-DSA-65 + Ed25519 signatures.
                  The default for every new user.
    rsa4096-v1    RSA-4096 OAEP key wrap, RSA-PSS signatures. The original
                  design. Kept so that users and records created before the
                  migration still open, and selectable with
                  SCRCP_SUITE=rsa4096-v1 for comparison runs.

The suite is chosen per key, not per database: a hybrid clinician can still
wrap to a researcher who has not rotated yet, and the record carries one
wrapped key per recipient in that recipient's own suite. Adding a third
suite means one new class here and nothing anywhere else.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric import rsa

from . import crypto_utils as cu

DEFAULT_SUITE = "hybrid-pq-v1"


@dataclass(frozen=True)
class Suite:
    name: str
    wrap_label: str
    sign_label: str
    generate: Callable[[], Any]
    dump_public: Callable[[Any], bytes]
    seal_private: Callable[[Any, str], bytes]
    wrap: Callable[[Any, bytes], bytes]
    unwrap: Callable[[Any, bytes], bytes]
    sign: Callable[[Any, bytes], bytes]
    verify: Callable[[Any, bytes, bytes], bool]


RSA4096 = Suite(
    name="rsa4096-v1",
    wrap_label="RSA-OAEP-4096",
    sign_label="RSA-PSS / SHA-256",
    generate=cu.generate_rsa_keypair,
    dump_public=cu.serialize_public_key,
    seal_private=cu.encrypt_private_key_with_password,
    wrap=cu.rsa_oaep_encrypt,
    unwrap=cu.rsa_oaep_decrypt,
    sign=cu.rsa_pss_sign,
    verify=cu.rsa_pss_verify,
)

HYBRID_PQ = Suite(
    name="hybrid-pq-v1",
    wrap_label="ML-KEM-768 + X25519",
    sign_label="ML-DSA-65 + Ed25519",
    generate=cu.generate_hybrid_keypair,
    dump_public=cu.serialize_hybrid_public_key,
    seal_private=cu.seal_hybrid_private_key,
    wrap=cu.hybrid_wrap,
    unwrap=cu.hybrid_unwrap,
    sign=cu.hybrid_sign,
    verify=cu.hybrid_verify,
)

SUITES = {s.name: s for s in (RSA4096, HYBRID_PQ)}


def active() -> Suite:
    """The suite new users get: SCRCP_SUITE if set, else the hybrid suite."""
    name = os.environ.get("SCRCP_SUITE", DEFAULT_SUITE)
    if name not in SUITES:
        raise ValueError(f"Unknown SCRCP_SUITE '{name}'. Known: {', '.join(SUITES)}")
    return SUITES[name]


def for_key(key: Any) -> Suite:
    """The suite a public or private key belongs to."""
    if isinstance(key, (cu.HybridPublicKey, cu.HybridPrivateKey)):
        return HYBRID_PQ
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return RSA4096
    raise TypeError(f"No suite for key type {type(key).__name__}")


def load_public(blob: bytes) -> Any:
    """Public key from the users table, whichever suite wrote it."""
    if blob.lstrip().startswith(b"-----BEGIN"):
        return cu.deserialize_public_key(blob)
    return cu.deserialize_hybrid_public_key(blob)


def open_private(blob: bytes, password: str) -> Any:
    """Decrypt a stored private key with the user's password."""
    if blob.lstrip().startswith(b"-----BEGIN"):
        return cu.decrypt_private_key_with_password(blob, password)
    return cu.open_hybrid_private_key(blob, password)
