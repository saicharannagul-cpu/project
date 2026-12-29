"""SQLite connection management. Modular: replace create_engine() to upgrade.

Phase 2 (GAP-014): database files (including WAL/SHM sidecars and backups)
are restricted to owner-only access (0600) on POSIX. This is a filesystem
hygiene control, not at-rest encryption: production deployments must keep
``DK_DB_PATH`` on an encrypted volume (BitLocker/LUKS/FileVault); see
``docs/PRIVACY.md``.
"""
from __future__ import annotations
import os
import warnings
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from config.settings import SETTINGS
from database.models import Base


def ensure_secure_permissions(path: Path | str) -> None:
    """Best-effort owner-only (0600) permissions for a database file.

    Also covers SQLite WAL/SHM sidecars, which contain database content. On
    Windows ``os.chmod`` cannot express POSIX ACLs, so this is a no-op there
    and volume encryption + user ACLs are the control (see PRIVACY.md).
    Failures warn instead of raising so scans never break on odd filesystems.
    """
    if os.name != "posix":
        return
    target = Path(path)
    candidates = [target, target.with_name(target.name + "-wal"),
                  target.with_name(target.name + "-shm")]
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            os.chmod(candidate, 0o600)
        except OSError as exc:
            warnings.warn(f"could not set 0600 on {candidate.name}: {exc}")


def _engine():
    eng = create_engine(f"sqlite:///{SETTINGS.resolved_db_path()}", future=True,
                        connect_args={"check_same_thread": False})

    @event.listens_for(eng, "connect")
    def _pragma(dbapi_conn, _rec):                       # noqa: ANN001
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.close()
    return eng


ENGINE = _engine()
SessionLocal = sessionmaker(bind=ENGINE, expire_on_commit=False, future=True)


def init_db() -> list[str]:
    Base.metadata.create_all(ENGINE)
    ensure_secure_permissions(SETTINGS.resolved_db_path())
    return sorted(Base.metadata.tables)


@contextmanager
def get_session() -> Iterator[Session]:
    s = SessionLocal()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()
