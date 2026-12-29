"""Phase 2 (tasks 2.1-2.5, 2.7, 2.9): signatures, releases, KB, outputs."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
from datetime import datetime
from pathlib import Path

import joblib
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

import models.prediction as prediction
from models.signing import generate_keypair, sign_file, write_public_key

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def keys(tmp_path):
    trusted = tmp_path / "trusted_keys"
    seed, pub = generate_keypair()
    write_public_key(trusted / "t1.pub", key_id="t1", public_key=pub)
    return trusted, seed, "t1"


@pytest.fixture
def model_dir(tmp_path, monkeypatch):
    models = tmp_path / "models"
    models.mkdir()
    joblib.dump({"weights": [1, 2, 3]}, models / "good.joblib")
    monkeypatch.setattr(prediction, "MODELS", models)
    return models


# -- load_model signature policy -------------------------------------------


def test_load_model_unsigned_default_warns_and_loads(model_dir, tmp_path):
    assert prediction.load_model("good") == {"weights": [1, 2, 3]}


def test_load_model_unsigned_strict_refuses(model_dir, tmp_path, keys):
    trusted, _, _ = keys
    assert prediction.load_model("good", require_signature=True,
                                 trusted_keys_dir=trusted) is None


def test_load_model_signed_loads_even_strict(model_dir, keys):
    trusted, seed, key_id = keys
    sign_file(model_dir / "good.joblib", seed=seed, key_id=key_id)
    assert prediction.load_model("good", require_signature=True,
                                 trusted_keys_dir=trusted) == {"weights": [1, 2, 3]}


def test_load_model_tampered_always_refuses(model_dir, keys):
    trusted, seed, key_id = keys
    sign_file(model_dir / "good.joblib", seed=seed, key_id=key_id)
    (model_dir / "good.joblib").write_bytes(b"tampered")
    assert prediction.load_model("good", trusted_keys_dir=trusted) is None
    assert prediction.load_model("good", require_signature=True,
                                 trusted_keys_dir=trusted) is None


def test_load_model_wrong_key_refuses(model_dir, tmp_path):
    trusted = tmp_path / "trusted_keys"
    seed_a, _ = generate_keypair()
    _, pub_b = generate_keypair()
    write_public_key(trusted / "b.pub", key_id="b", public_key=pub_b)
    sign_file(model_dir / "good.joblib", seed=seed_a, key_id="a")
    assert prediction.load_model("good", trusted_keys_dir=trusted) is None
    assert prediction.load_model("good", require_signature=True,
                                 trusted_keys_dir=trusted) is None


def test_load_model_env_strict_refuses_unsigned(model_dir, tmp_path, keys, monkeypatch):
    trusted, _, _ = keys
    monkeypatch.setenv("DK_REQUIRE_SIGNATURES", "1")
    assert prediction.load_model("good", trusted_keys_dir=trusted) is None


# -- release manager signatures ---------------------------------------------


def _release_dirs(tmp_path):
    models = tmp_path / "live"
    models.mkdir()
    joblib.dump({"v": 1}, models / "m.joblib")
    (models / "m.metadata.json").write_text('{"version": "1"}', encoding="utf-8")
    return models, tmp_path / "releases", tmp_path / "snapshots"


def test_signed_archive_and_verified_rollback(tmp_path, keys):
    from models.release_manager import archive_current_models, restore_model_release

    trusted, seed, key_id = keys
    models, releases, snapshots = _release_dirs(tmp_path)
    manifest = archive_current_models(models, releases, "r1", signer=(key_id, seed))
    assert manifest["schema_version"] == 2
    assert manifest["signer_id"] == key_id
    assert set(manifest["signatures"]) == {"m.joblib", "m.metadata.json"}

    joblib.dump({"v": 2}, models / "m.joblib")  # live moves on
    result = restore_model_release(models, releases, "r1", snapshots,
                                   trusted_keys_dir=trusted,
                                   require_signatures=True)
    assert result["signer_id"] == key_id
    assert joblib.load(models / "m.joblib") == {"v": 1}
    assert (models / "m.joblib.sig").is_file()  # sidecars re-materialised
    assert result["pre_rollback_snapshot"]
    assert joblib.load(models / "m.joblib") == {"v": 1}


def test_rollback_refuses_tampered_release_before_staging(tmp_path, keys):
    from models.release_manager import archive_current_models, restore_model_release

    trusted, seed, key_id = keys
    models, releases, snapshots = _release_dirs(tmp_path)
    archive_current_models(models, releases, "r1", signer=(key_id, seed))
    (releases / "r1" / "m.metadata.json").write_text('{"version": "EVIL"}',
                                                     encoding="utf-8")
    with pytest.raises(ValueError, match="integrity|signature"):
        restore_model_release(models, releases, "r1", snapshots,
                              trusted_keys_dir=trusted)
    # Nothing staged, and no pre-rollback snapshot was even taken.
    assert joblib.load(models / "m.joblib") == {"v": 1}
    assert not snapshots.exists() or not any(snapshots.iterdir())


def test_legacy_v1_manifest_restores_default_refuses_strict(tmp_path, keys):
    import hashlib

    from models.release_manager import restore_model_release

    trusted, _, _ = keys
    models, releases, snapshots = _release_dirs(tmp_path)
    release_dir = releases / "legacy"
    release_dir.mkdir(parents=True)
    payload = (models / "m.joblib").read_bytes()
    (release_dir / "m.joblib").write_bytes(payload)
    (release_dir / "manifest.json").write_text(json.dumps({
        "schema_version": 1, "release_id": "legacy",
        "files": {"m.joblib": hashlib.sha256(payload).hexdigest()}}),
        encoding="utf-8")
    joblib.dump({"v": 9}, models / "m.joblib")
    restore_model_release(models, releases, "legacy", snapshots,
                          trusted_keys_dir=trusted)
    assert joblib.load(models / "m.joblib") == {"v": 1}
    joblib.dump({"v": 9}, models / "m.joblib")
    with pytest.raises(ValueError, match="no signature"):
        restore_model_release(models, releases, "legacy", snapshots,
                              trusted_keys_dir=trusted, require_signatures=True)


# -- knowledge base tamper-evidence ------------------------------------------


@pytest.fixture
def kb_copy(tmp_path):
    from knowledge_base import KB_FILES

    destination = tmp_path / "kb"
    destination.mkdir()
    for name in (*KB_FILES, "KB_VERSION", "kb_manifest.json", "kb_manifest.json.sig"):
        shutil.copy(ROOT / "knowledge_base" / name, destination / name)
    return destination


def test_kb_copy_verifies_then_tamper_detected(kb_copy):
    from knowledge_base import verify_kb

    assert verify_kb(kb_copy).status == "valid"
    target = kb_copy / "verified_domains.json"
    target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
    tampered = verify_kb(kb_copy)
    assert tampered.valid is False and tampered.status == "tampered"


def test_kb_missing_sidecar_is_unsigned(kb_copy):
    from knowledge_base import verify_kb

    (kb_copy / "kb_manifest.json.sig").unlink()
    verdict = verify_kb(kb_copy)
    assert verdict.valid is False and verdict.status == "unsigned"


def test_kb_version_drift_is_invalid(kb_copy):
    from knowledge_base import verify_kb

    (kb_copy / "KB_VERSION").write_text("9.9.9\n", encoding="utf-8")
    verdict = verify_kb(kb_copy)
    assert verdict.valid is False and verdict.status == "invalid"


def test_threat_index_strict_refuses_tampered_kb(kb_copy, monkeypatch):
    import database.repository as repo
    from models.signing import SignatureError

    target = kb_copy / "verified_domains.json"
    target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
    monkeypatch.setattr("knowledge_base.kb_dir", lambda: kb_copy)
    monkeypatch.setenv("DK_REQUIRE_SIGNATURES", "1")
    repo._KB_CHECK_CACHE.clear()
    try:
        with pytest.raises(SignatureError):
            repo.ThreatIndex.load(db_available=False)
    finally:
        repo._KB_CHECK_CACHE.clear()


# -- sealed byte-identity ------------------------------------------------------


def test_sealed_artifacts_have_canonical_line_endings():
    """Sealed files must contain no CR bytes (see .gitattributes).

    Hashes and signatures cover exact bytes; a CRLF checkout (Windows default
    without .gitattributes) would break KB/threshold verification. This test
    fails loudly on any platform if that regresses.
    """
    from knowledge_base import KB_FILES

    sealed = [ROOT / "knowledge_base" / name
              for name in (*KB_FILES, "KB_VERSION", "kb_manifest.json",
                            "kb_manifest.json.sig")]
    sealed += [ROOT / "config" / "thresholds.json",
               ROOT / "config" / "thresholds.json.sig"]
    sealed += sorted((ROOT / "trusted_keys").glob("*.pub"))
    assert sealed
    for path in sealed:
        assert b"\r" not in path.read_bytes(), path


# -- thresholds --------------------------------------------------------------


def test_thresholds_load_from_signed_file():
    from detection.evidence_aggregator import load_thresholds

    loaded = load_thresholds()
    assert (loaded.version, loaded.safe_max, loaded.scam_min) == (
        "thresholds-v1-29.9-70.0", 29.9, 70.0)
    assert loaded.source == "signed-file" and loaded.verified is True


def test_thresholds_fallback_matches_signed_file():
    """Compiled defaults must equal the signed file (no silent drift)."""
    import detection.evidence_aggregator as agg

    record = json.loads((ROOT / "config" / "thresholds.json").read_text(
        encoding="utf-8"))
    assert (agg._DEFAULT_THRESHOLD_VERSION, agg._DEFAULT_SAFE_MAX,
            agg._DEFAULT_SCAM_MIN) == (
        record["threshold_version"], record["safe_max"], record["scam_min"])
    assert (agg.THRESHOLD_VERSION, agg.SAFE_MAX, agg.SCAM_MIN) == (
        record["threshold_version"], record["safe_max"], record["scam_min"])


def test_thresholds_tampered_falls_back_with_warning(tmp_path, keys):
    import warnings

    from detection.evidence_aggregator import load_thresholds

    trusted, seed, key_id = keys
    target = tmp_path / "thresholds.json"
    target.write_text(json.dumps({"threshold_version": "thresholds-v1-1.0-2.0",
                                  "safe_max": 1.0, "scam_min": 2.0}),
                      encoding="utf-8")
    sign_file(target, seed=seed, key_id=key_id)
    assert load_thresholds(target, trusted_keys_dir=trusted).verified is True
    target.write_text(json.dumps({"threshold_version": "thresholds-v1-1.0-99.0",
                                  "safe_max": 1.0, "scam_min": 99.0}),
                      encoding="utf-8")
    with pytest.warns(UserWarning, match="signature"):
        fallback = load_thresholds(target, trusted_keys_dir=trusted)
    assert fallback.source == "defaults" and fallback.verified is False


# -- versioned outputs --------------------------------------------------------


def test_risk_result_carries_versions_and_model_ledger():
    from detection.risk_engine import RiskEngine

    engine = RiskEngine(log_predictions=False)
    result = engine.scan_message("Your parcel is out for delivery.")
    assert result.kb_version == "1.0.0"
    assert isinstance(result.threat_snapshot_version, str)
    assert [entry["name"] for entry in result.model_details] == [
        "url_model", "message_model", "brand_model", "category_model"]
    for entry in result.model_details:
        assert set(entry) == {"name", "version", "score", "calibrated",
                              "applicability", "latency_ms"}
        assert entry["calibrated"] is False
    by_name = {entry["name"]: entry for entry in result.model_details}
    assert by_name["message_model"]["applicability"] in {"unavailable", "direct"}
    payload = result.as_dict()
    assert payload["kb_version"] == "1.0.0"
    assert payload["model_details"]


def test_signals_carry_timestamps():
    from detection import Signal

    signal = Signal("x", "ml", "weak", "d", "s", 0.5, 1.0)
    stamp = signal.as_dict()["timestamp"]
    datetime.fromisoformat(stamp)  # must be ISO-8601


# -- backup / restore / permissions -------------------------------------------


def _seed_db(path: Path) -> None:
    from database.models import Base

    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    engine.dispose()


def test_backup_writes_manifest_and_restricts_modes(tmp_path):
    from scripts.backup_database import backup_database

    source = tmp_path / "a.db"
    _seed_db(source)
    destination = tmp_path / "b.db"
    result = backup_database(source, destination)
    manifest_path = destination.with_name(destination.name + ".manifest.json")
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["sha256"] == result["sha256"]
    assert manifest["integrity"] == "ok"
    if os.name == "posix":
        import stat

        assert stat.S_IMODE(destination.stat().st_mode) == 0o600
        assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o600


def test_restore_verifies_manifest_and_refuses_tamper(tmp_path):
    from scripts.backup_database import backup_database
    from scripts.restore_database import restore_database

    source = tmp_path / "a.db"
    _seed_db(source)
    backup = tmp_path / "b.db"
    backup_database(source, backup)
    restored = tmp_path / "c.db"
    assert restore_database(backup, restored)["manifest_verified"] is True
    with backup.open("r+b") as stream:
        stream.seek(64)
        stream.write(b"XX")
    with pytest.raises(ValueError, match="manifest"):
        restore_database(backup, tmp_path / "d.db")


def test_ensure_secure_permissions_tolerates_missing(tmp_path):
    from database.connection import ensure_secure_permissions

    ensure_secure_permissions(tmp_path / "nope.db")  # must not raise


# -- retention: targeted erasure ----------------------------------------------


@pytest.fixture
def log_session(tmp_path):
    from database.models import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'prune.sqlite3'}")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def test_delete_prediction_log_by_id(log_session):
    from database.models import PredictionLog
    from scripts.prune_prediction_logs import delete_prediction_log_by_id

    log_session.add_all([PredictionLog(input_type="url", verdict="SCAM"),
                         PredictionLog(input_type="message", verdict="UNVERIFIED")])
    log_session.commit()
    ids = [row.id for row in log_session.scalars(select(PredictionLog)).all()]
    assert delete_prediction_log_by_id(log_session, ids[0]) is True
    log_session.commit()
    remaining = log_session.scalars(select(PredictionLog)).all()
    assert [row.id for row in remaining] == ids[1:]
    assert delete_prediction_log_by_id(log_session, 999999) is False
    with pytest.raises((TypeError, ValueError)):
        delete_prediction_log_by_id(log_session, 0)


def test_vacuum_after_delete(log_session):
    from database.models import PredictionLog
    from scripts.prune_prediction_logs import (
        delete_prediction_log_by_id, vacuum_database)

    log_session.add(PredictionLog(input_type="url", verdict="SCAM"))
    log_session.commit()
    row_id = log_session.scalars(select(PredictionLog)).one().id
    assert delete_prediction_log_by_id(log_session, row_id) is True
    log_session.commit()
    vacuum_database(log_session)  # must not raise on a file-backed db
    assert log_session.scalars(select(PredictionLog)).all() == []
