"""Alembic environment (Phase 2, GAP-013): backup-before-migrate included.

Every online migration first takes a verified SQLite backup of a non-empty
database and aborts when the backup fails, so a failed migration can never
strand an operator without a rollback path. See alembic.ini for URL
resolution and docs/PRIVACY.md for backup handling.
"""
from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, unquote

from alembic import context
from sqlalchemy import create_engine

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config.settings import SETTINGS  # noqa: E402
from database.models import Base  # noqa: E402
from scripts.backup_database import backup_database  # noqa: E402

log = logging.getLogger("alembic.env")

config = context.config
target_metadata = Base.metadata


def _db_url() -> str:
    override = os.environ.get("DK_ALEMBIC_URL")
    if override:
        return override
    cli_path = context.get_x_argument(as_dictionary=True).get("db_path")
    if cli_path:
        return f"sqlite:///{Path(cli_path).expanduser().resolve()}"
    url = config.get_main_option("sqlalchemy.url") or ""
    if url.startswith("sqlite:///"):
        raw = unquote(url[len("sqlite:///"):])
        if raw not in ("", ":memory:") and not os.path.isabs(raw):
            return f"sqlite:///{ROOT / raw}"
        if url:
            return url
    return f"sqlite:///{SETTINGS.resolved_db_path()}"


def _sqlite_file(url: str) -> Path | None:
    if not url.startswith("sqlite:///"):
        return None
    raw = unquote(urlparse(url).path)
    if raw in ("", "/", ":memory:"):
        return None
    if os.name == "nt" and len(raw) > 2 and raw.startswith("/") and raw[2] == ":":
        raw = raw[1:]  # urlparse yields /C:/... on Windows
    return Path(raw)


def _backup_before_migrate(url: str) -> None:
    db_file = _sqlite_file(url)
    if db_file is None or not db_file.is_file() or db_file.stat().st_size == 0:
        return  # fresh database: nothing to preserve
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    destination = db_file.parent / "migration_backups" / f"pre-migrate-{stamp}.db"
    # backup_database raises on any failure: the migration aborts with the
    # original database untouched (fail closed, never migrate unbacked-up).
    result = backup_database(db_file, destination)
    log.info("pre-migration backup: %s (%s bytes, sha256 %s)",
             result["destination"], result["bytes"], str(result["sha256"])[:16])


def run_migrations_offline() -> None:
    context.configure(url=_db_url(), target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    url = _db_url()
    _backup_before_migrate(url)
    engine = create_engine(url, future=True)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
