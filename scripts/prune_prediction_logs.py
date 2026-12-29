#!/usr/bin/env python3
"""Preview or delete prediction-log rows older than a retention period.

Phase 2: `--delete-id` erases one exact row (data-subject erasure requests),
`--vacuum` reclaims the freed pages afterwards so deleted content is not
left recoverable in the file. Scheduled pruning (cron / Task Scheduler) and
the 90-day default retention policy are documented in docs/PRIVACY.md.
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy import delete, func, select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from database.connection import get_session  # noqa: E402
from database.models import PredictionLog  # noqa: E402


def prune_prediction_logs(session: Session, *, older_than_days: int = 90,
                          apply: bool = False, now: datetime | None = None) -> int:
    """Return the number of expired rows; delete only when apply=True."""
    if isinstance(older_than_days, bool) or not isinstance(older_than_days, int):
        raise TypeError("older_than_days must be an integer")
    if older_than_days < 1 or older_than_days > 3650:
        raise ValueError("older_than_days must be between 1 and 3650")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    cutoff = (current.astimezone(timezone.utc) - timedelta(days=older_than_days)).replace(tzinfo=None)
    count = int(session.scalar(
        select(func.count()).select_from(PredictionLog).where(PredictionLog.created_at < cutoff)
    ) or 0)
    if apply and count:
        session.execute(delete(PredictionLog).where(PredictionLog.created_at < cutoff))
    return count


def delete_prediction_log_by_id(session: Session, log_id: int) -> bool:
    """Delete one exact prediction-log row; True when a row was removed."""
    if isinstance(log_id, bool) or not isinstance(log_id, int):
        raise TypeError("log_id must be an integer")
    if log_id < 1:
        raise ValueError("log_id must be positive")
    row = session.get(PredictionLog, log_id)
    if row is None:
        return False
    session.delete(row)
    session.flush()
    return True


def vacuum_database(session: Session) -> None:
    """VACUUM the SQLite file behind ``session`` outside any transaction."""
    session.commit()
    url = session.get_bind().url
    if url.get_backend_name() != "sqlite":
        raise ValueError("VACUUM is only supported for SQLite databases")
    database = url.database
    if not database or database == ":memory:":
        raise ValueError("cannot VACUUM an in-memory database")
    connection = sqlite3.connect(database, timeout=30)
    try:
        connection.execute("VACUUM")
        connection.commit()
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--older-than-days", type=int, default=90)
    parser.add_argument("--apply", action="store_true",
                        help="delete expired rows; without this flag, only preview the count")
    parser.add_argument("--delete-id", type=int, default=None,
                        help="erase one exact prediction-log row immediately (no preview)")
    parser.add_argument("--vacuum", action="store_true",
                        help="VACUUM the database after deleting so freed pages are reclaimed")
    args = parser.parse_args()
    with get_session() as session:
        if args.delete_id is not None:
            removed = delete_prediction_log_by_id(session, args.delete_id)
            print(f"prediction log row {args.delete_id} "
                  f"{'deleted' if removed else 'not found'}.")
            if removed and args.vacuum:
                vacuum_database(session)
            return 0
        count = prune_prediction_logs(session, older_than_days=args.older_than_days,
                                      apply=args.apply)
    action = "deleted" if args.apply else "would delete"
    print(f"{count} prediction log row(s) {action}.")
    if args.apply and args.vacuum and count:
        with get_session() as session:
            vacuum_database(session)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
