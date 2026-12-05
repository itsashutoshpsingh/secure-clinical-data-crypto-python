"""
legacy_rsa.py
=============

The original RSA-4096 suite: OAEP for key wrapping, PSS for signatures.

Before the post-quantum migration this code was in crypto_utils.py and every
data key and signature went through it. It is kept, unchanged apart from the
move, so that users and records created before the migration still open.
New users get the hybrid suite (see crypto_suite.py), and
test_default_path_never_calls_rsa checks that the default path never reaches
this file. RSA falls to Shor's algorithm; this file is the one place left to
retire once every legacy key has been rotated.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa

# RSA-4096 with the standard public exponent. 4096 is conservative but
# matches what most healthcare PKI deployments use.
RSA_KEY_BITS         = 4096
RSA_PUBLIC_EXPONENT  = 65537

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


def is_rsa_key(key) -> bool:
    return isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey))
