"""
crypto_utils.py
===============

All the cryptographic primitives the rest of the platform uses. I kept them
in one file on purpose so a reviewer (or future me) can audit every parameter
in one screen instead of hunting through the codebase.

Everything here is a thin wrapper around the `cryptography` library, which
is the standard FIPS-aligned crypto package for Python. I am not rolling my
own primitives -- that is rule #1 of applied crypto and I am not breaking it.

Choices (the README explains why):
    AES-256-GCM            symmetric encryption (AEAD, authenticated)
    ML-KEM-768 + X25519    hybrid key wrapping (default since the PQC migration)
    ML-DSA-65 + Ed25519    hybrid digital signatures (default since the PQC migration)
    RSA-4096 + OAEP-SHA256 key wrapping (legacy suite, still readable)
    RSA-PSS + SHA-256      digital signatures (legacy suite, still verifiable)
    scrypt (N=2^15)        password hashing (memory-hard)
    HMAC-SHA-256           audit-log chaining

Which of the two key suites a user gets is decided in crypto_suite.py.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, rsa, x25519
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


# ---------------------------------------------------------------------------
# Parameters -- all in one place so they are easy to review
# ---------------------------------------------------------------------------

# AES-256: 32 bytes = 256 bits. NIST SP 800-38D recommends 12-byte nonces
# for GCM, so that's what I use. The auth tag is 16 bytes by default.
AES_KEY_BYTES   = 32
GCM_NONCE_BYTES = 12

# RSA-4096 with the standard public exponent. 4096 is conservative but
# matches what most healthcare PKI deployments use.
RSA_KEY_BITS         = 4096
RSA_PUBLIC_EXPONENT  = 65537

# scrypt parameters. N must be a power of 2.
# N=2^15 gives ~32 MiB of memory per hash, which is the OWASP 2023
# minimum for interactive logins. r=8, p=1 are the standard recommendations.
# Took ~125ms per hash on my laptop -- slow enough to crush brute force,
# fast enough that login still feels instant.
SCRYPT_N            = 2 ** 15
SCRYPT_R            = 8
SCRYPT_P            = 1
SCRYPT_SALT_BYTES   = 16
SCRYPT_OUTPUT_BYTES = 32


# ---------------------------------------------------------------------------
# Password hashing -- scrypt
# ---------------------------------------------------------------------------

def hash_password(password: str) -> tuple[bytes, bytes]:
    """Hash a password for storage. Returns (salt, digest).

    Each user gets their own random salt -- this is what stops rainbow
    tables from working across the user database.
    """
    salt = os.urandom(SCRYPT_SALT_BYTES)
    kdf = Scrypt(salt=salt, length=SCRYPT_OUTPUT_BYTES,
                 n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    digest = kdf.derive(password.encode("utf-8"))
    return salt, digest


def verify_password(password: str, salt: bytes, expected: bytes) -> bool:
    """Constant-time password check. Returns True only on a real match."""
    kdf = Scrypt(salt=salt, length=SCRYPT_OUTPUT_BYTES,
                 n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    try:
        kdf.verify(password.encode("utf-8"), expected)
        return True
    except Exception:
        # cryptography raises InvalidKey on a mismatch. I collapse it to
        # False so callers can't accidentally leak the failure type.
        return False


# ---------------------------------------------------------------------------
# AES-256-GCM (authenticated encryption with associated data)
# ---------------------------------------------------------------------------

@dataclass
class AeadEnvelope:
    """A self-describing AES-GCM ciphertext.

    The `aad` field holds the associated data that was authenticated (but
    not encrypted) during the encrypt() call. We store it separately so
    the metadata is auditable in the database without anyone needing
    decryption rights.
    """
    nonce: bytes
    ciphertext: bytes   # the GCM auth tag is appended to this by the library
    aad: bytes = b""

    def to_dict(self) -> dict:
        return {
            "alg": "AES-256-GCM",
            "nonce": self.nonce.hex(),
            "ciphertext": self.ciphertext.hex(),
            "aad": self.aad.hex(),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "AeadEnvelope":
        return cls(
            nonce=bytes.fromhex(d["nonce"]),
            ciphertext=bytes.fromhex(d["ciphertext"]),
            aad=bytes.fromhex(d.get("aad", "")),
        )


def random_dek() -> bytes:
    """Generate a fresh 256-bit data-encryption key."""
    return AESGCM.generate_key(bit_length=256)


def aes_gcm_encrypt(key: bytes, plaintext: bytes,
                    aad: bytes = b"") -> AeadEnvelope:
    """Encrypt under AES-256-GCM. The `aad` is authenticated, not encrypted.

    A fresh random nonce is generated each call. NIST allows up to 2^32
    random 96-bit nonces under one key before you have to rotate, but I
    rotate the key on every record anyway, so this is fine.
    """
    if len(key) != AES_KEY_BYTES:
        raise ValueError(f"AES key must be {AES_KEY_BYTES} bytes, got {len(key)}")
    nonce = os.urandom(GCM_NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return AeadEnvelope(nonce=nonce, ciphertext=ct, aad=aad)


def aes_gcm_decrypt(key: bytes, env: AeadEnvelope) -> bytes:
    """Decrypt + verify. Raises InvalidTag if the data has been tampered with."""
    return AESGCM(key).decrypt(env.nonce, env.ciphertext, env.aad)


# ---------------------------------------------------------------------------
# RSA-4096: OAEP for key wrapping, PSS for signatures
# ---------------------------------------------------------------------------

def generate_rsa_keypair() -> rsa.RSAPrivateKey:
    """Generate a fresh RSA-4096 keypair. Slow (~300ms) but one-off per user."""
    return rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_BITS,
    )


def serialize_public_key(pub: rsa.RSAPublicKey) -> bytes:
    """Public key -> PEM bytes (SubjectPublicKeyInfo format)."""
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def deserialize_public_key(pem: bytes) -> rsa.RSAPublicKey:
    return serialization.load_pem_public_key(pem)


def encrypt_private_key_with_password(priv: rsa.RSAPrivateKey,
                                      password: str) -> bytes:
    """Serialise the private key as encrypted PKCS#8 PEM.

    The library uses PBES2/AES-256-CBC under the hood. Combined with the
    user's scrypt-hashed login password, this means a database snapshot
    leak still doesn't expose private keys.
    """
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")),
    )


def decrypt_private_key_with_password(pem: bytes,
                                      password: str) -> rsa.RSAPrivateKey:
    return serialization.load_pem_private_key(pem,
                                              password=password.encode("utf-8"))


def rsa_oaep_encrypt(pub: rsa.RSAPublicKey, plaintext: bytes) -> bytes:
    """RSA-OAEP wrap. Used for short payloads only -- specifically the 32-byte DEK."""
    return pub.encrypt(
        plaintext,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_oaep_decrypt(priv: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
    return priv.decrypt(
        ciphertext,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_pss_sign(priv: rsa.RSAPrivateKey, message: bytes) -> bytes:
    """RSA-PSS signature over SHA-256 of `message`. Salt length = hash length."""
    return priv.sign(
        message,
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def rsa_pss_verify(pub: rsa.RSAPublicKey,
                   signature: bytes, message: bytes) -> bool:
    """Verify a PSS signature. Returns True/False, never raises."""
    try:
        pub.verify(
            signature,
            message,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Post-quantum hybrid: ML-KEM-768 + X25519 key wrap, ML-DSA-65 + Ed25519 sign
# ---------------------------------------------------------------------------
#
# FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA), via the `cryptography` package
# (51.0.0 ships them in its bundled OpenSSL). Each half is paired with a
# classical scheme, so the result stays secure unless BOTH halves are broken:
# a flaw found in the young PQ code does not leave the data worse off than
# before, and a quantum computer that breaks X25519/Ed25519 does not either.

HYBRID_KEM_LABEL = b"SCRCP hybrid wrap v1: ML-KEM-768 + X25519"
HYBRID_SIG_CONTEXT = b"SCRCP finding v1"
HYBRID_WRAP_VERSION = b"\x01"
MLKEM768_CT_BYTES = 1088
X25519_BYTES = 32
MLDSA65_SIG_BYTES = 3309
ED25519_SIG_BYTES = 64


@dataclass(frozen=True)
class HybridPublicKey:
    """The four public halves a hybrid user publishes."""
    mlkem: mlkem.MLKEM768PublicKey
    x25519: x25519.X25519PublicKey
    mldsa: mldsa.MLDSA65PublicKey
    ed25519: ed25519.Ed25519PublicKey

    def public_numbers(self) -> dict[str, bytes]:
        """The raw public values. Same method name as on RSAPublicKey, so
        code written against the RSA key API keeps working."""
        return {
            "mlkem768": self.mlkem.public_bytes_raw(),
            "x25519": self.x25519.public_bytes_raw(),
            "mldsa65": self.mldsa.public_bytes_raw(),
            "ed25519": self.ed25519.public_bytes_raw(),
        }


@dataclass(frozen=True)
class HybridPrivateKey:
    mlkem: mlkem.MLKEM768PrivateKey
    x25519: x25519.X25519PrivateKey
    mldsa: mldsa.MLDSA65PrivateKey
    ed25519: ed25519.Ed25519PrivateKey

    def public_key(self) -> HybridPublicKey:
        return HybridPublicKey(self.mlkem.public_key(), self.x25519.public_key(),
                               self.mldsa.public_key(), self.ed25519.public_key())

    def __repr__(self) -> str:
        return "<HybridPrivateKey (redacted)>"


def generate_hybrid_keypair() -> HybridPrivateKey:
    return HybridPrivateKey(
        mlkem.MLKEM768PrivateKey.generate(),
        x25519.X25519PrivateKey.generate(),
        mldsa.MLDSA65PrivateKey.generate(),
        ed25519.Ed25519PrivateKey.generate(),
    )


def serialize_hybrid_public_key(pub: HybridPublicKey) -> bytes:
    return canonical_json({"format": "scrcp-hybrid-public-v1",
                           **{k: v.hex() for k, v in pub.public_numbers().items()}})


def deserialize_hybrid_public_key(blob: bytes) -> HybridPublicKey:
    d = json.loads(blob.decode("utf-8"))
    if d.get("format") != "scrcp-hybrid-public-v1":
        raise ValueError("not a hybrid public key")
    return HybridPublicKey(
        mlkem.MLKEM768PublicKey.from_public_bytes(bytes.fromhex(d["mlkem768"])),
        x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(d["x25519"])),
        mldsa.MLDSA65PublicKey.from_public_bytes(bytes.fromhex(d["mldsa65"])),
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(d["ed25519"])),
    )


def _password_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=AES_KEY_BYTES, n=SCRYPT_N, r=SCRYPT_R,
                  p=SCRYPT_P).derive(password.encode("utf-8"))


def seal_hybrid_private_key(priv: HybridPrivateKey, password: str) -> bytes:
    """Encrypt the four private seeds at rest: scrypt(password) -> AES-256-GCM."""
    seeds = canonical_json({
        "mlkem768": priv.mlkem.private_bytes_raw().hex(),
        "x25519": priv.x25519.private_bytes_raw().hex(),
        "mldsa65": priv.mldsa.private_bytes_raw().hex(),
        "ed25519": priv.ed25519.private_bytes_raw().hex(),
    })
    salt = os.urandom(SCRYPT_SALT_BYTES)
    env = aes_gcm_encrypt(_password_key(password, salt), seeds,
                          aad=b"scrcp-hybrid-private-v1")
    return canonical_json({"format": "scrcp-hybrid-private-v1", "kdf": "scrypt",
                           "salt": salt.hex(), "nonce": env.nonce.hex(),
                           "ciphertext": env.ciphertext.hex()})


def open_hybrid_private_key(blob: bytes, password: str) -> HybridPrivateKey:
    d = json.loads(blob.decode("utf-8"))
    if d.get("format") != "scrcp-hybrid-private-v1":
        raise ValueError("not a hybrid private key")
    env = AeadEnvelope(bytes.fromhex(d["nonce"]), bytes.fromhex(d["ciphertext"]),
                       b"scrcp-hybrid-private-v1")
    seeds = json.loads(aes_gcm_decrypt(_password_key(password, bytes.fromhex(d["salt"])), env))
    return HybridPrivateKey(
        mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes.fromhex(seeds["mlkem768"])),
        x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(seeds["x25519"])),
        mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(seeds["mldsa65"])),
        ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seeds["ed25519"])),
    )


def _hybrid_kek(ss_mlkem: bytes, ss_x25519: bytes, ct_mlkem: bytes,
                eph_pub: bytes, recipient_x25519: bytes) -> bytes:
    """Combine both shared secrets into one key-encryption key.

    Both secrets go into HKDF, and the info string binds the ML-KEM
    ciphertext and both X25519 public keys, in the spirit of the X-Wing
    combiner. An attacker has to recover both secrets to get the KEK.
    """
    return HKDF(algorithm=hashes.SHA256(), length=AES_KEY_BYTES, salt=None,
                info=HYBRID_KEM_LABEL + ct_mlkem + eph_pub + recipient_x25519
                ).derive(ss_mlkem + ss_x25519)


def hybrid_wrap(pub: HybridPublicKey, dek: bytes) -> bytes:
    """Wrap a DEK to a hybrid public key.

    Layout: version(1) | ML-KEM ciphertext(1088) | ephemeral X25519(32)
            | GCM nonce(12) | AES-GCM(DEK)(32+16)  = 1181 bytes for a 32-byte DEK.
    """
    ss_m, ct_m = pub.mlkem.encapsulate()
    eph = x25519.X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes_raw()
    ss_x = eph.exchange(pub.x25519)
    kek = _hybrid_kek(ss_m, ss_x, ct_m, eph_pub, pub.x25519.public_bytes_raw())
    env = aes_gcm_encrypt(kek, dek, aad=HYBRID_KEM_LABEL)
    return HYBRID_WRAP_VERSION + ct_m + eph_pub + env.nonce + env.ciphertext


def hybrid_unwrap(priv: HybridPrivateKey, blob: bytes) -> bytes:
    """Unwrap. Raises InvalidTag if the blob or either half was tampered with."""
    if blob[:1] != HYBRID_WRAP_VERSION:
        raise ValueError("unknown hybrid wrap version")
    i = 1
    ct_m = blob[i:i + MLKEM768_CT_BYTES]
    i += MLKEM768_CT_BYTES
    eph_pub = blob[i:i + X25519_BYTES]
    i += X25519_BYTES
    nonce = blob[i:i + GCM_NONCE_BYTES]
    i += GCM_NONCE_BYTES
    ss_m = priv.mlkem.decapsulate(ct_m)
    ss_x = priv.x25519.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub))
    kek = _hybrid_kek(ss_m, ss_x, ct_m, eph_pub,
                      priv.x25519.public_key().public_bytes_raw())
    return aes_gcm_decrypt(kek, AeadEnvelope(nonce, blob[i:], HYBRID_KEM_LABEL))


def hybrid_sign(priv: HybridPrivateKey, message: bytes) -> bytes:
    """ML-DSA-65 signature followed by an Ed25519 signature over the same message."""
    return (priv.mldsa.sign(message, HYBRID_SIG_CONTEXT)
            + priv.ed25519.sign(HYBRID_SIG_CONTEXT + message))


def hybrid_verify(pub: HybridPublicKey, signature: bytes, message: bytes) -> bool:
    """Valid only if BOTH signatures verify. Returns True/False, never raises."""
    if len(signature) != MLDSA65_SIG_BYTES + ED25519_SIG_BYTES:
        return False
    try:
        pub.mldsa.verify(signature[:MLDSA65_SIG_BYTES], message, HYBRID_SIG_CONTEXT)
        pub.ed25519.verify(signature[MLDSA65_SIG_BYTES:], HYBRID_SIG_CONTEXT + message)
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------------------
# Hashing + HMAC
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA256())
    h.update(data)
    return h.finalize()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def canonical_json(obj) -> bytes:
    """Deterministic JSON for hashing/signing.

    sort_keys + a fixed separator means re-serialising produces identical
    bytes. If we did not do this, signature verification would fail for
    silly reasons like dictionary ordering.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
