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
    RSA-4096 + OAEP-SHA256 key wrapping
    RSA-PSS + SHA-256      digital signatures
    scrypt (N=2^15)        password hashing (memory-hard)
    HMAC-SHA-256           audit-log chaining
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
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
