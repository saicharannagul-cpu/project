#!/usr/bin/env python3
"""Restore a verified SQLite backup atomically into a destination database.

Phase 2: when a ``<backup>.manifest.json`` sidecar exists, the backup's
SHA-256 is checked against it before anything is restored (fail closed on
mismatch); the restored database is restricted to 0600 (POSIX).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config.settings import SETTINGS  # noqa: E402
from database.connection import ensure_secure_permissions  # noqa: E402
from scripts.backup_database import BACKUP_MANIFEST_FORMAT  # noqa: E402


def verify_backup_manifest(backup: Path) -> dict[str, object] | None:
    """Verify ``backup`` against its manifest sidecar; None when absent."""
    manifest_path = backup.with_name(backup.name + ".manifest.json")
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Backup manifest unreadable: {exc}") from exc
    if manifest.get("format") != BACKUP_MANIFEST_FORMAT:
        raise ValueError("Backup manifest has an unsupported format.")
    digest = hashlib.sha256()
    with backup.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != manifest.get("sha256"):
        raise ValueError("Backup SHA-256 does not match its manifest; refusing restore.")
    return manifest


def _integrity(path: Path) -> tuple[str, int]:
    uri = f"file:{path.resolve().as_posix()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as con:
        result = con.execute("PRAGMA integrity_check").fetchone()
        tables = con.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
    return (str(result[0]) if result else "missing result", int(tables))


def restore_database(backup: Path, destination: Path) -> dict[str, object]:
    backup = Path(backup)
    destination = Path(destination)
    if not backup.is_file():
        raise FileNotFoundError(f"Backup does not exist: {backup}")
    if backup.resolve() == destination.resolve():
        raise ValueError("Restore destination must differ from the backup")

    manifest = verify_backup_manifest(backup)
    integrity, tables = _integrity(backup)
    if manifest is not None and int(manifest.get("table_count", tables)) != tables:
        raise ValueError("Backup table count does not match its manifest; refusing restore.")
    if integrity != "ok":
        raise sqlite3.DatabaseError(f"Backup integrity check failed: {integrity}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".restore.tmp")
    if temporary.exists():
        temporary.unlink()
    try:
        # SQLite backup API gives a consistent copy even if the source is in WAL mode.
        with closing(sqlite3.connect(f"file:{backup.resolve().as_posix()}?mode=ro", uri=True)) as src:
            with closing(sqlite3.connect(temporary)) as dst:
                src.backup(dst)
                dst.commit()
        restored_integrity, restored_tables = _integrity(temporary)
        if restored_integrity != "ok" or restored_tables != tables:
            raise sqlite3.DatabaseError(
                f"Restored database verification failed: integrity={restored_integrity}, "
                f"tables={restored_tables}, expected_tables={tables}"
            )
        # Replace only after the temporary restore has passed integrity checks.
        temporary.replace(destination)
    except Exception:
        if temporary.exists():
            temporary.unlink()
        raise

    final_integrity, final_tables = _integrity(destination)
    if final_integrity != "ok" or final_tables != tables:
        raise sqlite3.DatabaseError("Final restored database failed verification")
    ensure_secure_permissions(destination)
    return {
        "destination": str(destination),
        "bytes": destination.stat().st_size,
        "integrity": final_integrity,
        "table_count": final_tables,
        "manifest_verified": manifest is not None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=SETTINGS.resolved_db_path())
    args = parser.parse_args()
    print(restore_database(args.backup, args.output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
