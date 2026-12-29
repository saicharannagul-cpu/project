"""Add KB/snapshot provenance columns to prediction_logs (Phase 2).

Revision ID: 0002 (down_revision 0001). The server defaults keep legacy rows
readable as "" (matching the ORM Python-side defaults); downgrade drops the
columns again. SQLite >= 3.35 supports DROP COLUMN (bundled with the
supported Pythons).
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("prediction_logs",
                  sa.Column("kb_version", sa.String(40), server_default="",
                            nullable=True))
    op.add_column("prediction_logs",
                  sa.Column("threat_snapshot_version", sa.String(80), server_default="",
                            nullable=True))


def downgrade() -> None:
    op.drop_column("prediction_logs", "threat_snapshot_version")
    op.drop_column("prediction_logs", "kb_version")
