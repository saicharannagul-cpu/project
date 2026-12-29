"""Phase 2 (task 2.1): Ed25519 correctness, sidecars and trust policy.

The RFC 8032 section 7 vectors pin the pure-Python implementation in
``models/signing.py``; any arithmetic regression fails loudly here.
"""
from __future__ import annotations

import base64
import json

import pytest

from models import signing
from models.signing import (
    ed25519_sign,
    ed25519_verify,
    ed25519_pubkey_from_seed,
    generate_keypair,
    load_trusted_keys,
    sign_file,
    verify_file,
    write_public_key,
)

# RFC 8032 section 7.1 (empty message).
RFC1_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC1_PUB = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
RFC1_SIG = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
RFC1_MSG = bytes.fromhex("")

# RFC 8032 section 7.1 (one-byte message).
RFC2_SEED = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
RFC2_PUB = bytes.fromhex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
RFC2_SIG = bytes.fromhex(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
RFC2_MSG = bytes.fromhex("72")

# RFC 8032 section 7.1 (two-byte message).
RFC3_SEED = bytes.fromhex(
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
RFC3_PUB = bytes.fromhex(
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
RFC3_SIG = bytes.fromhex(
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
    "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")
RFC3_MSG = bytes.fromhex("af82")
@pytest.mark.parametrize("seed,pub,sig,msg", [
    (RFC1_SEED, RFC1_PUB, RFC1_SIG, RFC1_MSG),
    (RFC2_SEED, RFC2_PUB, RFC2_SIG, RFC2_MSG),
    (RFC3_SEED, RFC3_PUB, RFC3_SIG, RFC3_MSG),
])
def test_rfc8032_vectors(seed, pub, sig, msg):
    assert ed25519_pubkey_from_seed(seed) == pub
    assert ed25519_sign(seed, msg) == sig
    assert ed25519_verify(pub, msg, sig) is True


def test_rfc8032_tampered_signature_rejected():
    bad = bytearray(RFC2_SIG)
    bad[10] ^= 0xFF
    assert ed25519_verify(RFC2_PUB, RFC2_MSG, bytes(bad)) is False


def test_verify_rejects_wrong_lengths():
    assert ed25519_verify(b"short", RFC2_MSG, RFC2_SIG) is False
    assert ed25519_verify(RFC2_PUB, RFC2_MSG, b"short") is False


def test_keygen_roundtrip():
    seed, pub = generate_keypair()
    assert len(seed) == 32 and len(pub) == 32
    assert ed25519_pubkey_from_seed(seed) == pub
    sig = ed25519_sign(seed, b"digital kavach release")
    assert ed25519_verify(pub, b"digital kavach release", sig) is True
    assert ed25519_verify(pub, b"digital kavach releasE", sig) is False


def test_file_sidecar_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("DK_REQUIRE_SIGNATURES", "0")
    trusted = tmp_path / "trusted_keys"
    seed, pub = generate_keypair()
    write_public_key(trusted / "test-01.pub", key_id="test-01",
                     public_key=pub, owner="test", created="2026-12-29")
    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(b"fake-model-bytes")
    record = sign_file(artifact, seed=seed, key_id="test-01")
    assert record["algorithm"] == "Ed25519"
    verdict = verify_file(artifact, trusted_keys_dir=trusted)
    assert verdict.valid and verdict.status == "valid" and verdict.key_id == "test-01"


def test_verify_file_detects_tamper(tmp_path):
    trusted = tmp_path / "trusted_keys"
    seed, pub = generate_keypair()
    write_public_key(trusted / "test-01.pub", key_id="test-01", public_key=pub)
    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(b"fake-model-bytes")
    sign_file(artifact, seed=seed, key_id="test-01")
    artifact.write_bytes(b"fake-model-BYTES")  # tamper after signing
    verdict = verify_file(artifact, trusted_keys_dir=trusted)
    assert verdict.valid is False and verdict.status == "invalid"


def test_verify_file_rejects_wrong_key(tmp_path):
    trusted = tmp_path / "trusted_keys"
    seed_a, _ = generate_keypair()
    _seed_b, pub_b = generate_keypair()
    # Only key B is trusted, but the artifact was signed by key A.
    write_public_key(trusted / "key-b.pub", key_id="key-b", public_key=pub_b)
    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(b"fake-model-bytes")
    sign_file(artifact, seed=seed_a, key_id="key-a")
    verdict = verify_file(artifact, trusted_keys_dir=trusted)
    assert verdict.valid is False and verdict.status == "untrusted-key"


def test_verify_file_unsigned(tmp_path):
    verdict = verify_file(tmp_path / "nope.joblib", trusted_keys_dir=tmp_path)
    assert verdict.valid is False and verdict.status == "unsigned"


def test_revoked_key_never_verifies(tmp_path):
    trusted = tmp_path / "trusted_keys"
    seed, pub = generate_keypair()
    pub_path = trusted / "old.pub"
    write_public_key(pub_path, key_id="old", public_key=pub)
    record = json.loads(pub_path.read_text(encoding="utf-8"))
    record["status"] = "revoked"
    pub_path.write_text(json.dumps(record), encoding="utf-8")
    assert "old" not in load_trusted_keys(trusted)
    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(b"fake-model-bytes")
    sign_file(artifact, seed=seed, key_id="old")
    verdict = verify_file(artifact, trusted_keys_dir=trusted)
    assert verdict.valid is False and verdict.status == "untrusted-key"


def test_require_valid_signature_policy(tmp_path, monkeypatch):
    trusted = tmp_path / "trusted_keys"
    seed, pub = generate_keypair()
    write_public_key(trusted / "k.pub", key_id="k", public_key=pub)
    good = tmp_path / "good.joblib"
    good.write_bytes(b"ok")
    sign_file(good, seed=seed, key_id="k")
    assert signing.require_valid_signature(good, trusted_keys_dir=trusted).valid

    unsigned = tmp_path / "unsigned.joblib"
    unsigned.write_bytes(b"ok")
    monkeypatch.delenv("DK_REQUIRE_SIGNATURES", raising=False)
    assert signing.require_valid_signature(
        unsigned, trusted_keys_dir=trusted).status == "unsigned"  # default warns
    monkeypatch.setenv("DK_REQUIRE_SIGNATURES", "1")
    with pytest.raises(signing.SignatureError):
        signing.require_valid_signature(unsigned, trusted_keys_dir=trusted)
    with pytest.raises(signing.SignatureError):
        signing.require_valid_signature(unsigned, trusted_keys_dir=trusted,
                                        require_signature=True)
    # A bad signature fails closed even in default mode.
    tampered = tmp_path / "tampered.joblib"
    tampered.write_bytes(b"ok")
    sign_file(tampered, seed=seed, key_id="k")
    tampered.write_bytes(b"EVIL")
    monkeypatch.delenv("DK_REQUIRE_SIGNATURES", raising=False)
    with pytest.raises(signing.SignatureError):
        signing.require_valid_signature(tampered, trusted_keys_dir=trusted)


def test_signing_module_is_stdlib_only():
    import ast
    tree = ast.parse((signing.__file__ and open(signing.__file__, encoding="utf-8").read()))
    stdlib = {"base64", "hashlib", "json", "logging", "os", "secrets",
              "dataclasses", "pathlib", "typing", "__future__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in stdlib, alias.name
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] in stdlib, node.module
