"""Hash-verified model release archiving and rollback primitives.

Phase 2 adds detached Ed25519 signatures (schema v2 manifests): archives may
embed per-file signature records plus the signer id, and rollback verifies
every signature against the trusted keys *before* staging anything. Schema
v1 (hash-only) archives remain restorable in non-strict mode.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from models.signing import (
    SIG_FORMAT,
    TRUSTED_KEYS_DIR,
    ed25519_sign,
    ed25519_verify,
    load_trusted_keys,
)

log = logging.getLogger("models.release_manager")

_RELEASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _validate_release_id(value: str) -> str:
    if not isinstance(value, str) or not _RELEASE_ID.fullmatch(value) or value in {".", ".."}:
        raise ValueError("Invalid release ID; use 1-64 letters, digits, dots, underscores or hyphens.")
    return value


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _signature_record(payload: bytes, *, seed: bytes, key_id: str) -> dict[str, Any]:
    return {
        "format": SIG_FORMAT,
        "algorithm": "Ed25519",
        "key_id": key_id,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "signature_b64": base64.b64encode(ed25519_sign(seed, payload)).decode("ascii"),
        "signed_at": datetime.now(timezone.utc).isoformat(),
    }


def archive_current_models(models_dir: Path, releases_dir: Path, release_id: str,
                           *, signer: tuple[str, bytes] | None = None) -> dict:
    """Archive live artifacts; with ``signer=(key_id, seed)`` embed signatures."""
    release_id = _validate_release_id(release_id)
    models_dir, releases_dir = models_dir.resolve(), releases_dir.resolve()
    release_dir = (releases_dir / release_id).resolve()
    if release_dir.parent != releases_dir or release_dir.exists():
        raise FileExistsError("Release directory already exists or escapes the release root.")
    artifacts = sorted(models_dir.glob("*.joblib")) if models_dir.is_dir() else []
    if not artifacts:
        raise FileNotFoundError("No model artifacts found to archive.")
    release_dir.mkdir(parents=True)
    files: dict[str, str] = {}
    signatures: dict[str, dict[str, Any] | None] = {}
    for artifact in artifacts:
        companions = [artifact.with_name(artifact.stem + ".metadata.json"),
                      artifact.with_name(artifact.stem + ".calibration.json"),
                      artifact.with_name(artifact.name + ".sig")]
        for source in (artifact, *companions):
            if source.is_file():
                destination = release_dir / source.name
                shutil.copy2(source, destination)
                files[source.name] = _sha256(destination)
    if signer is not None:
        key_id, seed = signer
        if len(bytes(seed)) != 32:
            raise ValueError("signer seed must be 32 bytes")
        for name in files:
            if name.endswith(".sig"):
                continue  # sidecars are hashed, not signed
            signatures[name] = _signature_record(
                (release_dir / name).read_bytes(), seed=bytes(seed), key_id=key_id)
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "release_id": release_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "files": files,
        "signer_id": signer[0] if signer else None,
        "signatures": signatures,
    }
    (release_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def _verify_signature_record(name: str, payload: bytes, record: Any,
                             trusted_keys: dict) -> None:
    if not isinstance(record, dict) or record.get("format") != SIG_FORMAT:
        raise ValueError(f"Release signature for {name} is malformed.")
    if hashlib.sha256(payload).hexdigest() != record.get("sha256"):
        raise ValueError(f"Release signature for {name} does not match its bytes.")
    key = trusted_keys.get(record.get("key_id"))
    if key is None:
        raise ValueError(f"Release signature for {name} is from an untrusted key.")
    try:
        signature = base64.b64decode(record["signature_b64"], validate=True)
    except (KeyError, ValueError) as exc:
        raise ValueError(f"Release signature for {name} is malformed: {exc}") from exc
    if not ed25519_verify(key.public_key, payload, signature):
        raise ValueError(f"Release signature verification failed for {name}.")


def _verify_release_signatures(release_dir: Path, files: dict[str, str],
                               manifest: dict[str, Any], trusted_keys_dir: Path,
                               *, strict: bool) -> None:
    """Verify embedded + sidecar signatures BEFORE any snapshot or staging."""
    trusted_keys = load_trusted_keys(trusted_keys_dir)
    embedded = manifest.get("signatures") or {}
    for name in files:
        if name.endswith(".sig"):
            continue
        payload = (release_dir / name).read_bytes()
        record = embedded.get(name) if isinstance(embedded, dict) else None
        if record is not None:
            _verify_signature_record(name, payload, record, trusted_keys)
            continue
        sidecar = release_dir / (name + ".sig")
        if sidecar.is_file():
            try:
                sidecar_record = json.loads(sidecar.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError(f"Release sidecar for {name} is unreadable: {exc}") from exc
            _verify_signature_record(name, payload, sidecar_record, trusted_keys)
            continue
        message = f"Release file {name} has no signature."
        if strict:
            raise ValueError(message + " Strict rollback refuses unsigned releases.")
        log.warning("%s Proceeding with hash check only (non-strict).", message)


def restore_model_release(models_dir: Path, releases_dir: Path, release_id: str,
                          snapshots_dir: Path, *,
                          trusted_keys_dir: Path | None = None,
                          require_signatures: bool | None = None) -> dict:
    release_id = _validate_release_id(release_id)
    models_dir, releases_dir, snapshots_dir = (
        models_dir.resolve(), releases_dir.resolve(), snapshots_dir.resolve()
    )
    release_dir = (releases_dir / release_id).resolve()
    if release_dir.parent != releases_dir or not release_dir.is_dir():
        raise FileNotFoundError("Requested model release does not exist.")
    manifest_path = release_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") not in (1, 2) or manifest.get("release_id") != release_id:
        raise ValueError("Invalid model release manifest.")
    files = manifest.get("files")
    if not isinstance(files, dict) or not any(name.endswith(".joblib") for name in files):
        raise ValueError("Release manifest contains no model artifact.")
    for name, expected_hash in files.items():
        if Path(name).name != name or not isinstance(expected_hash, str):
            raise ValueError("Invalid file entry in model release manifest.")
        source = release_dir / name
        if not source.is_file() or _sha256(source) != expected_hash:
            raise ValueError(f"Model release integrity check failed for {name}.")

    # Signatures are verified BEFORE the pre-rollback snapshot and staging so
    # a tampered release can never displace the live artifacts.
    strict = (require_signatures if require_signatures is not None
              else os.environ.get("DK_REQUIRE_SIGNATURES") == "1")
    _verify_release_signatures(release_dir, files, manifest,
                               Path(trusted_keys_dir) if trusted_keys_dir else TRUSTED_KEYS_DIR,
                               strict=strict)

    # Preserve the currently active set before changing anything.
    snapshot_id = datetime.now(timezone.utc).strftime("pre-rollback-%Y%m%dT%H%M%S%fZ")
    snapshot = archive_current_models(models_dir, snapshots_dir, snapshot_id)
    models_dir.mkdir(parents=True, exist_ok=True)
    staged = []
    try:
        for name, expected_hash in files.items():
            source = release_dir / name
            temporary = models_dir / (name + ".rollback.tmp")
            shutil.copy2(source, temporary)
            if _sha256(temporary) != expected_hash:
                raise ValueError(f"Staged model integrity check failed for {name}.")
            staged.append((temporary, models_dir / name))
        for temporary, destination in staged:
            temporary.replace(destination)
    finally:
        for temporary, _ in staged:
            temporary.unlink(missing_ok=True)
    # Re-materialise embedded signatures as sidecars so the restored live
    # directory verifies exactly like a freshly signed one.
    embedded = manifest.get("signatures") or {}
    sidecars_written = []
    if isinstance(embedded, dict):
        for name, record in embedded.items():
            if not isinstance(record, dict) or (models_dir / (name + ".sig")).exists():
                continue
            (models_dir / (name + ".sig")).write_text(
                json.dumps(record, indent=2) + "\n", encoding="utf-8")
            sidecars_written.append(name + ".sig")
    return {"release_id": release_id, "restored_files": sorted(files),
            "pre_rollback_snapshot": snapshot_id,
            "signer_id": manifest.get("signer_id"),
            "sidecars_written": sorted(sidecars_written)}
