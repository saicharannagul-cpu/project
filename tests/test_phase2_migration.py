"""Phase 2 (task 2.8): alembic chain, legacy upgrade, downgrade, backups."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def alembic_config(tmp_path, monkeypatch):
    db = tmp_path / "mig.sqlite3"
    monkeypatch.setenv("DK_ALEMBIC_URL", f"sqlite:///{db}")
    config = Config()
    config.set_main_option("script_location", str(ROOT / "alembic"))
    return config, db


def _schema_fingerprint(db_path: Path) -> dict[str, list[tuple[str, str]]]:
    engine = create_engine(f"sqlite:///{db_path}")
    try:
        inspector = inspect(engine)
        out = {}
        for table in sorted(inspector.get_table_names()):
            if table == "alembic_version":
                continue
            out[table] = sorted((col["name"], str(col["type"]))
                                for col in inspector.get_columns(table))
        return out
    finally:
        engine.dispose()


def test_fresh_upgrade_matches_init_db_schema(alembic_config, tmp_path):
    """upgrade head from empty == init_db() schema, column for column."""
    from database.models import Base

    config, db = alembic_config
    command.upgrade(config, "head")
    migrated = _schema_fingerprint(db)

    reference = tmp_path / "ref.sqlite3"
    engine = create_engine(f"sqlite:///{reference}")
    Base.metadata.create_all(engine)
    engine.dispose()
    assert migrated == _schema_fingerprint(reference)
    assert "kb_version" in dict(
        (name, typ) for name, typ in migrated["prediction_logs"])
    assert len(migrated) == 12


def test_legacy_upgrade_preserves_logs_and_history(alembic_config):
    """Pre-alembic database: stamp 0001, upgrade head, rows survive."""
    config, db = alembic_config
    command.upgrade(config, "0001")
    connection = sqlite3.connect(db)
    connection.execute(
        "INSERT INTO prediction_logs (input_type, verdict, risk_score) "
        "VALUES ('url', 'SCAM', 80.0)")
    connection.execute(
        "INSERT INTO update_history (source, status) VALUES ('feed', 'ok')")
    connection.execute("DELETE FROM alembic_version")  # simulate legacy db
    connection.commit()
    connection.close()

    command.stamp(config, "0001")
    command.upgrade(config, "head")

    connection = sqlite3.connect(db)
    try:
        logs = connection.execute(
            "SELECT input_type, verdict, kb_version, threat_snapshot_version "
            "FROM prediction_logs").fetchall()
        history = connection.execute(
            "SELECT source, status FROM update_history").fetchall()
    finally:
        connection.close()
    assert logs == [("url", "SCAM", "", "")]
    assert history == [("feed", "ok")]


def test_downgrade_and_reupgrade_cycle(alembic_config):
    config, db = alembic_config
    command.upgrade(config, "head")
    command.downgrade(config, "base")
    connection = sqlite3.connect(db)
    try:
        tables = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        connection.close()
    assert "prediction_logs" not in tables
    command.upgrade(config, "head")
    assert "prediction_logs" in _schema_fingerprint(db)


def test_migration_backs_up_non_empty_database(alembic_config):
    """Online migration of a non-empty db leaves a verified backup behind."""
    from scripts.backup_database import BACKUP_MANIFEST_FORMAT

    config, db = alembic_config
    command.upgrade(config, "0001")
    connection = sqlite3.connect(db)
    connection.execute("INSERT INTO update_history (source) VALUES ('x')")
    connection.commit()
    connection.close()

    import json

    command.upgrade(config, "head")  # non-empty db -> backup fires
    backups = sorted((db.parent / "migration_backups").glob("pre-migrate-*.db"))
    assert len(backups) >= 1
    manifest = json.loads(
        backups[-1].with_name(backups[-1].name + ".manifest.json").read_text(
            encoding="utf-8"))
    assert manifest["format"] == BACKUP_MANIFEST_FORMAT
    assert manifest["integrity"] == "ok"
