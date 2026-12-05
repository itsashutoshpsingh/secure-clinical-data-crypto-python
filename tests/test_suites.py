"""Tests for the crypto-agility layer and the hybrid post-quantum suite."""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from src import crypto_suite
from src import crypto_utils as cu
from src.platform import Platform
from tests.test_scrcp import TestRunner


@pytest.fixture(scope="module")
def hybrid_pair():
    priv = cu.generate_hybrid_keypair()
    return priv, priv.public_key()


def test_full_suite_under_legacy_rsa(tmp_path, monkeypatch):
    """The unchanged 21-check runner also passes on the original RSA suite."""
    monkeypatch.setenv("SCRCP_SUITE", "rsa4096-v1")
    assert TestRunner(str(tmp_path / "rsa.db")).run() == 0


def test_default_suite_is_hybrid(monkeypatch):
    monkeypatch.delenv("SCRCP_SUITE", raising=False)
    assert crypto_suite.active() is crypto_suite.HYBRID_PQ


def test_unknown_suite_fails_closed(monkeypatch):
    monkeypatch.setenv("SCRCP_SUITE", "rsa1024")
    with pytest.raises(ValueError):
        crypto_suite.active()


def test_hybrid_wrap_roundtrip_and_size(hybrid_pair):
    priv, pub = hybrid_pair
    dek = cu.random_dek()
    blob = cu.hybrid_wrap(pub, dek)
    assert len(blob) == 1 + 1088 + 32 + 12 + 32 + 16
    assert cu.hybrid_unwrap(priv, blob) == dek


@pytest.mark.parametrize("offset", [5, 1 + 1088 + 3, len(b"x") + 1088 + 32 + 2, -1])
def test_hybrid_wrap_tamper_detected(hybrid_pair, offset):
    """Flipping a bit in the ML-KEM ciphertext, the X25519 share, the nonce or
    the wrapped key must make unwrapping fail."""
    priv, pub = hybrid_pair
    blob = bytearray(cu.hybrid_wrap(pub, cu.random_dek()))
    blob[offset] ^= 0x01
    with pytest.raises(InvalidTag):
        cu.hybrid_unwrap(priv, bytes(blob))


def test_hybrid_wrong_recipient_cannot_unwrap(hybrid_pair):
    _, pub = hybrid_pair
    other = cu.generate_hybrid_keypair()
    with pytest.raises(InvalidTag):
        cu.hybrid_unwrap(other, cu.hybrid_wrap(pub, cu.random_dek()))


def test_hybrid_signature_needs_both_halves(hybrid_pair):
    priv, pub = hybrid_pair
    msg = cu.sha256(b"finding")
    sig = cu.hybrid_sign(priv, msg)
    assert len(sig) == 3309 + 64
    assert cu.hybrid_verify(pub, sig, msg)
    assert not cu.hybrid_verify(pub, sig, cu.sha256(b"other"))
    # Break only the ML-DSA half, then only the Ed25519 half.
    for i in (0, 3309):
        bad = bytearray(sig)
        bad[i] ^= 0x01
        assert not cu.hybrid_verify(pub, bytes(bad), msg)
    # A signature made by another key does not verify.
    other = cu.generate_hybrid_keypair()
    assert not cu.hybrid_verify(pub, cu.hybrid_sign(other, msg), msg)


def test_public_bundle_holds_no_private_material(hybrid_pair):
    priv, pub = hybrid_pair
    blob = cu.serialize_hybrid_public_key(pub)
    for seed in (priv.mlkem.private_bytes_raw(), priv.mldsa.private_bytes_raw(),
                 priv.x25519.private_bytes_raw(), priv.ed25519.private_bytes_raw()):
        assert seed.hex().encode() not in blob
    assert cu.deserialize_hybrid_public_key(blob).public_numbers() == pub.public_numbers()


def test_private_seal_needs_password(hybrid_pair):
    priv, _ = hybrid_pair
    sealed = cu.seal_hybrid_private_key(priv, "Correct#2026")
    opened = cu.open_hybrid_private_key(sealed, "Correct#2026")
    assert opened.public_key().public_numbers() == priv.public_key().public_numbers()
    with pytest.raises(InvalidTag):
        cu.open_hybrid_private_key(sealed, "wrong")


def test_mixed_suites_interoperate(tmp_path, monkeypatch):
    """A user created before the migration (RSA) and one created after (hybrid)
    can still share records and verify each other's findings."""
    monkeypatch.setenv("SCRCP_SUITE", "rsa4096-v1")
    plat = Platform.open(tmp_path / "mixed.db")
    plat.auth.create_user(user_id="old_alice", password="Researcher#2026", role="researcher")
    monkeypatch.setenv("SCRCP_SUITE", "hybrid-pq-v1")
    plat.auth.create_user(user_id="bob", password="Clinician#2026", role="clinician")
    plat.auth.create_user(user_id="new_alice", password="Researcher#2026", role="researcher")
    plat.auth.create_user(user_id="carol", password="Auditor#2026", role="auditor")

    bob = plat.auth.login("bob", "Clinician#2026")
    old = plat.auth.login("old_alice", "Researcher#2026")
    new = plat.auth.login("new_alice", "Researcher#2026")
    carol = plat.auth.login("carol", "Auditor#2026")
    assert crypto_suite.for_key(old.private_key) is crypto_suite.RSA4096
    assert crypto_suite.for_key(new.private_key) is crypto_suite.HYBRID_PQ

    rid = plat.records.upload_patient_data(bob, plaintext=b"PT_00001 HbA1c 7.1",
                                           recipients=["old_alice", "new_alice"],
                                           study_id="S1")
    assert plat.records.decrypt_record(old, rid) == b"PT_00001 HbA1c 7.1"
    assert plat.records.decrypt_record(new, rid) == b"PT_00001 HbA1c 7.1"

    for sess in (old, new):
        fid = plat.records.publish_finding(sess, plaintext=b"f", recipients=["bob"],
                                           study_id="S1", finding_title="t")
        ok, msg = plat.records.verify_record(carol, fid)
        assert ok, msg


def test_default_path_never_calls_rsa(tmp_path, monkeypatch):
    """Run the unchanged 21-check suite on the default suite while counting every
    call into legacy_rsa.py. The default path must never reach the RSA code."""
    import sys

    monkeypatch.delenv("SCRCP_SUITE", raising=False)
    calls = []

    def prof(frame, event, arg):
        if event == "call" and frame.f_code.co_filename.endswith("legacy_rsa.py"):
            calls.append(frame.f_code.co_name)

    sys.setprofile(prof)
    try:
        rc = TestRunner(str(tmp_path / "trap.db")).run()
    finally:
        sys.setprofile(None)
    assert rc == 0
    assert calls == []
