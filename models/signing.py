"""Ed25519 signing and verification for release artifacts (Phase 2, GAP-008).

Tamper-evidence for models, the knowledge-base manifest and the threshold
set. This module is stdlib-only on purpose: signature verification must work
on the bare runtime (and in CI) without the ML stack.

Backend note: the Ed25519 implementation below is a straightforward port of
the RFC 8032 reference arithmetic. The wire format is standard raw Ed25519
(32-byte public key, 64-byte signature over the message bytes), so keys and
signatures interoperate with audited libraries (``cryptography``, age,
minisign-style tooling). Correctness is pinned by the RFC 8032 section 7
test vectors in ``tests/test_phase2_signing.py``. The pure-Python scalar
multiplication is variable-time; signing happens only in the offline release
ceremony (see ``docs/KEY_CEREMONY.md``), never on a request path.

On-disk formats (all JSON, UTF-8):

* ``trusted_keys/<key-id>.pub`` -- public key record
  ``{"format": "digital-kavach-pubkey/v1", "key_id", "algorithm": "Ed25519",
  "public_key_hex", "created", "owner", "status"}``. Only ``status ==
  "active"`` keys verify. Public keys are safe to commit; private seeds must
  never touch the repository (see ``trusted_keys/README.md``).
* ``<artifact>.sig`` sidecar --
  ``{"format": "digital-kavach-sig/v1", "algorithm": "Ed25519", "key_id",
  "sha256", "signature_b64", "signed_at"}``. The signature covers the raw
  artifact bytes; ``sha256`` is a redundant integrity field that makes
  corruption-vs-tamper diagnosis explicit.

Verification policy (fail closed on bad signatures):

* sidecar present and valid      -> artifact accepted (status ``valid``)
* sidecar present but bad key/signature/hash -> artifact REFUSED, always
* sidecar missing                -> strict mode refuses; default mode logs a
  warning and proceeds (signatures are additive in Phase 2)
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger("models.signing")

REPO_ROOT = Path(__file__).resolve().parents[1]
TRUSTED_KEYS_DIR = REPO_ROOT / "trusted_keys"

PUBKEY_FORMAT = "digital-kavach-pubkey/v1"
SIG_FORMAT = "digital-kavach-sig/v1"
ALGORITHM = "Ed25519"


class SignatureError(ValueError):
    """Raised when strict signature verification refuses an artifact."""


# ---------------------------------------------------------------------------
# RFC 8032 Ed25519 arithmetic (reference port, see module docstring)
# ---------------------------------------------------------------------------

# Prime for the underlying field 2**255 - 19.
_Q = 2**255 - 19
# Curve constant d = -121665 * inv(121666).
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
# Order of the base point.
_L = 2**252 + 27742317777372353535851937790883648493
# sqrt(-1) mod q, used by point decompression.
_SQRT_M1 = pow(2, (_Q - 1) // 4, _Q)
# Compressed base point (RFC 8032 section 5.1.5: 0x58 followed by 31 0x66
# bytes); the affine y is derived from it so the constant cannot be
# mistranscribed. Top bit is 0, i.e. the base point has even x.
_GY = int.from_bytes(bytes.fromhex("58" + "66" * 31), "little")


def _inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


def _xrecover(y: int) -> int:
    """Recover the x-coordinate for a compressed point (low bit 0)."""
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _SQRT_M1) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("no square root for compressed point")
    return x


def _encodeint(value: int) -> bytes:
    return value.to_bytes(32, "little")


def _decodeint(data: bytes) -> int:
    if len(data) != 32:
        raise ValueError("integer encoding must be 32 bytes")
    return int.from_bytes(data, "little")


def _encodepoint(point: tuple[int, int, int, int]) -> bytes:
    """Encode an extended-coordinate point (X, Y, Z, T) compressed."""
    x, y, z, _t = point
    inv_z = _inv(z)
    x_affine = (x * inv_z) % _Q
    y_affine = (y * inv_z) % _Q
    encoded = (y_affine & ((1 << 255) - 1)) | ((x_affine & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decodepoint(data: bytes) -> tuple[int, int, int, int]:
    """Decode a compressed point, rejecting off-curve inputs."""
    if len(data) != 32:
        raise ValueError("point encoding must be 32 bytes")
    raw = int.from_bytes(data, "little")
    sign = (raw >> 255) & 1
    y = raw & ((1 << 255) - 1)
    if y >= _Q:
        raise ValueError("compressed y out of range")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    # Reject points that are not on the twisted curve
    # -x^2 + y^2 = 1 + d*x^2*y^2 (small-subgroup defence).
    if (-x * x + y * y - 1 - _D * x * x % _Q * y * y % _Q) % _Q != 0:
        raise ValueError("point is not on the curve")
    return (x, y, 1, (x * y) % _Q)


def _edwards_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (t1 * 2 * _D * t2) % _Q
    d = (z1 * 2 * z2) % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _scalarmult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    if scalar < 0:
        raise ValueError("scalar must be non-negative")
    result = (0, 1, 1, 0)  # identity
    addend = point
    while scalar:
        if scalar & 1:
            result = _edwards_add(result, addend)
        addend = _edwards_add(addend, addend)
        scalar >>= 1
    return result


def _base_point() -> tuple[int, int, int, int]:
    # The RFC base point has even x (compressed top bit 0); xrecover may
    # return either root, so normalise explicitly.
    x = _xrecover(_GY)
    if x & 1:
        x = _Q - x
    return (x, _GY, 1, (x * _GY) % _Q)


_BASE_POINT = _base_point()
assert _encodepoint(_BASE_POINT) == bytes.fromhex("58" + "66" * 31), \
    "base point constant is wrong"


def _scalarmult_base(scalar: int) -> tuple[int, int, int, int]:
    return _scalarmult(_BASE_POINT, scalar % _L)


def _hint(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def _secret_scalar(seed: bytes) -> int:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    hashed = hashlib.sha512(seed).digest()
    # Clamp exactly as RFC 8032 section 5.1.5.
    return int.from_bytes(hashed[:32], "little") & ~(1 + 2 + 4 + (1 << 255)) | (1 << 254)


def ed25519_pubkey_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte public key for a 32-byte private seed."""
    return _encodepoint(_scalarmult_base(_secret_scalar(seed)))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with a 32-byte seed; returns the 64-byte signature."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    hashed = hashlib.sha512(bytes(seed)).digest()
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    scalar = _secret_scalar(bytes(seed))
    prefix = hashed[32:]
    public = _encodepoint(_scalarmult_base(scalar))
    nonce = _hint(prefix + bytes(message)) % _L
    commitment = _encodepoint(_scalarmult_base(nonce))
    challenge = _hint(commitment + public + bytes(message)) % _L
    response = (nonce + challenge * scalar) % _L
    return commitment + _encodeint(response)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True iff ``signature`` is valid for ``message`` under ``public_key``."""
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        commitment = _decodepoint(signature[:32])
        point_a = _decodepoint(bytes(public_key))
        scalar_s = _decodeint(signature[32:])
        if scalar_s >= _L:
            return False
        challenge = _hint(signature[:32] + bytes(public_key) + bytes(message)) % _L
        left = _scalarmult_base(scalar_s)
        right = _edwards_add(commitment, _scalarmult(point_a, challenge))
        return _encodepoint(left) == _encodepoint(right)
    except (ValueError, ArithmeticError):
        return False


# ---------------------------------------------------------------------------
# Keys, sidecars and file verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    public_key: bytes
    owner: str = ""
    created: str = ""
    status: str = "active"


@dataclass(frozen=True)
class SignatureVerification:
    """Outcome of verifying one artifact against its ``.sig`` sidecar."""

    valid: bool
    status: str  # valid | unsigned | invalid | untrusted-key | error
    key_id: str = ""
    detail: str = ""


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh (seed, public_key) pair from the OS CSPRNG."""
    seed = secrets.token_bytes(32)
    return seed, ed25519_pubkey_from_seed(seed)


def write_public_key(
    path: Path, *, key_id: str, public_key: bytes, owner: str = "", created: str = ""
) -> dict[str, Any]:
    """Write a ``trusted_keys/<key-id>.pub`` record (public half only)."""
    if len(public_key) != 32:
        raise ValueError("public key must be 32 bytes")
    record = {
        "format": PUBKEY_FORMAT,
        "key_id": key_id,
        "algorithm": ALGORITHM,
        "public_key_hex": bytes(public_key).hex(),
        "created": created,
        "owner": owner,
        "status": "active",
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def load_trusted_keys(trusted_keys_dir: Path | None = None) -> dict[str, TrustedKey]:
    """Load active ``*.pub`` records; malformed files are skipped with a warning."""
    directory = Path(trusted_keys_dir) if trusted_keys_dir else TRUSTED_KEYS_DIR
    keys: dict[str, TrustedKey] = {}
    if not directory.is_dir():
        log.warning("trusted keys directory missing: %s", directory)
        return keys
    for path in sorted(directory.glob("*.pub")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            if record.get("format") != PUBKEY_FORMAT or record.get("algorithm") != ALGORITHM:
                raise ValueError("unsupported key record format")
            if record.get("status") != "active":
                continue  # revoked/retired keys never verify
            public_key = bytes.fromhex(record["public_key_hex"])
            if len(public_key) != 32:
                raise ValueError("public key must be 32 bytes")
            key_id = str(record.get("key_id") or path.stem)
            keys[key_id] = TrustedKey(
                key_id=key_id,
                public_key=public_key,
                owner=str(record.get("owner", "")),
                created=str(record.get("created", "")),
                status="active",
            )
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            log.warning("skipping untrusted key file %s: %s", path.name, exc)
    return keys


def sign_file(path: Path, *, seed: bytes, key_id: str, signed_at: str = "") -> dict[str, Any]:
    """Sign ``path`` and write the ``<path>.sig`` sidecar; returns the record."""
    artifact = Path(path)
    payload = artifact.read_bytes()
    signature = ed25519_sign(bytes(seed), payload)
    record = {
        "format": SIG_FORMAT,
        "algorithm": ALGORITHM,
        "key_id": key_id,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "signed_at": signed_at,
    }
    artifact.with_name(artifact.name + ".sig").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )
    return record


def verify_file(
    path: Path,
    *,
    trusted_keys_dir: Path | None = None,
    trusted_keys: dict[str, TrustedKey] | None = None,
) -> SignatureVerification:
    """Verify ``path`` against its ``.sig`` sidecar (fail closed on bad sigs)."""
    artifact = Path(path)
    sidecar = artifact.with_name(artifact.name + ".sig")
    if not sidecar.is_file():
        return SignatureVerification(False, "unsigned", detail=f"no sidecar: {sidecar.name}")
    try:
        record = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return SignatureVerification(False, "error", detail=f"unreadable sidecar: {exc}")
    if record.get("format") != SIG_FORMAT or record.get("algorithm") != ALGORITHM:
        return SignatureVerification(False, "invalid", detail="unsupported sidecar format")
    try:
        payload = artifact.read_bytes()
    except OSError as exc:
        return SignatureVerification(False, "error", detail=f"unreadable artifact: {exc}")
    expected_hash = record.get("sha256")
    if not isinstance(expected_hash, str) or hashlib.sha256(payload).hexdigest() != expected_hash:
        return SignatureVerification(
            False, "invalid", str(record.get("key_id", "")), "sha256 mismatch: artifact changed"
        )
    key_id = str(record.get("key_id", ""))
    keys = trusted_keys if trusted_keys is not None else load_trusted_keys(trusted_keys_dir)
    key = keys.get(key_id)
    if key is None:
        return SignatureVerification(
            False, "untrusted-key", key_id, "signer is not an active trusted key"
        )
    try:
        signature = base64.b64decode(record["signature_b64"], validate=True)
    except (KeyError, ValueError, base64.binascii.Error) as exc:
        return SignatureVerification(False, "invalid", key_id, f"malformed signature: {exc}")
    if not ed25519_verify(key.public_key, payload, signature):
        return SignatureVerification(
            False, "invalid", key_id, "Ed25519 signature does not verify"
        )
    return SignatureVerification(True, "valid", key_id, "signature verifies")


def require_valid_signature(
    path: Path,
    *,
    trusted_keys_dir: Path | None = None,
    require_signature: bool = False,
) -> SignatureVerification:
    """Enforce the verification policy; raises ``SignatureError`` on refusal.

    A present-but-bad signature always raises. A missing sidecar raises only
    when ``require_signature`` is set (or ``DK_REQUIRE_SIGNATURES=1``); the
    default path logs a warning and returns the ``unsigned`` verdict.
    """
    strict = bool(require_signature or os.environ.get("DK_REQUIRE_SIGNATURES") == "1")
    verdict = verify_file(path, trusted_keys_dir=trusted_keys_dir)
    if verdict.valid:
        return verdict
    if verdict.status == "unsigned" and not strict:
        log.warning("%s has no .sig sidecar; proceeding (non-strict mode)", Path(path).name)
        return verdict
    raise SignatureError(f"{Path(path).name}: signature {verdict.status} ({verdict.detail})")
