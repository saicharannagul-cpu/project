#!/usr/bin/env python3
"""Create and verify a consistent SQLite backup using SQLite's backup API.

Phase 2: the backup file is restricted to 0600 (POSIX) and a
``<output>.manifest.json`` sidecar records its SHA-256 so restores can prove
the backup was not modified at rest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config.settings import SETTINGS  # noqa: E402
from database.connection import ensure_secure_permissions  # noqa: E402

BACKUP_MANIFEST_FORMAT = "digital-kavach-db-backup/v1"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_backup_manifest(destination: Path, *, source: Path, integrity: str,
                          table_count: int) -> dict[str, object]:
    manifest = {
        "format": BACKUP_MANIFEST_FORMAT,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source": str(source),
        "sha256": _sha256(destination),
        "bytes": destination.stat().st_size,
        "integrity": integrity,
        "table_count": int(table_count),
    }
    manifest_path = destination.with_name(destination.name + ".manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    ensure_secure_permissions(manifest_path)
    return manifest


def backup_database(source: Path, destination: Path) -> dict[str, object]:
    source = Path(source)
    destination = Path(destination)
    if not source.is_file():
        raise FileNotFoundError(f"Database does not exist: {source}")
    if source.resolve() == destination.resolve():
        raise ValueError("Backup destination must differ from the source database")

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    if temporary.exists():
        temporary.unlink()
    try:
        source_uri = f"file:{source.resolve().as_posix()}?mode=ro"
        with closing(sqlite3.connect(source_uri, uri=True)) as src:
            with closing(sqlite3.connect(temporary)) as dst:
                src.backup(dst)
                check = dst.execute("PRAGMA integrity_check").fetchone()
                if not check or check[0] != "ok":
                    raise sqlite3.DatabaseError(f"Backup integrity check failed: {check}")
                dst.commit()
        # Both SQLite connections are closed before replacing the destination.
        # Windows does not permit renaming an open database file.
        temporary.replace(destination)
    except Exception:
        if temporary.exists():
            temporary.unlink()
        raise

    destination_uri = f"file:{destination.resolve().as_posix()}?mode=ro"
    with closing(sqlite3.connect(destination_uri, uri=True)) as verify:
        integrity = verify.execute("PRAGMA integrity_check").fetchone()
        tables = verify.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
    if not integrity or integrity[0] != "ok":
        raise sqlite3.DatabaseError(f"Written backup failed integrity check: {integrity}")
    ensure_secure_permissions(destination)
    manifest = write_backup_manifest(destination, source=source,
                                     integrity=integrity[0], table_count=int(tables))
    return {
        "destination": str(destination),
        "bytes": destination.stat().st_size,
        "integrity": integrity[0],
        "table_count": int(tables),
        "sha256": manifest["sha256"],
        "manifest": str(destination.with_name(destination.name + ".manifest.json")),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=SETTINGS.resolved_db_path())
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = backup_database(args.source, args.output)
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
