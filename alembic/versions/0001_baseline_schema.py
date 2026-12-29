"""Baseline schema: all tables as of Phase 1 (pre-alembic init_db).

Revision ID: 0001 (down_revision None). Fresh `alembic upgrade head` from an
empty database must produce exactly the schema `init_db()` creates, minus
later revisions; tests/test_phase2_migration.py enforces column-by-column
equivalence with database.models.Base.metadata.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def _provenance_columns() -> list[sa.Column]:
    return [
        sa.Column("id", sa.String(160), primary_key=True),
        sa.Column("source", sa.String(200), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("verification_status", sa.String(80), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("last_verified_at", sa.DateTime(), nullable=True),
        sa.Column("expires_at", sa.String(40), nullable=True),
        sa.Column("version", sa.String(40), nullable=True),
    ]


def upgrade() -> None:
    op.create_table(
        "datasets",
        sa.Column("id", sa.String(160), primary_key=True),
        sa.Column("name", sa.String(200), nullable=True),
        sa.Column("official_url", sa.Text(), nullable=True),
        sa.Column("licence", sa.Text(), nullable=True),
        sa.Column("category", sa.String(80), nullable=True),
        sa.Column("file_path", sa.Text(), nullable=True),
        sa.Column("sha256", sa.String(80), nullable=True),
        sa.Column("record_count", sa.Integer(), nullable=True),
        sa.Column("label_definitions", sa.Text(), nullable=True),
        sa.Column("usage_restrictions", sa.Text(), nullable=True),
        sa.Column("collected_at", sa.DateTime(), nullable=True),
        sa.Column("last_verified_at", sa.DateTime(), nullable=True),
        sa.Column("version", sa.String(40), nullable=True),
    )
    op.create_table(
        "dataset_records",
        *_provenance_columns(),
        sa.Column("dataset_id", sa.String(160), nullable=True),
        sa.Column("record_type", sa.String(40), nullable=True),
        sa.Column("content", sa.Text(), nullable=True),
        sa.Column("normalized_content", sa.Text(), nullable=True),
        sa.Column("label", sa.String(40), nullable=True),
        sa.Column("language", sa.String(20), nullable=True),
        sa.Column("split", sa.String(20), nullable=True),
        sa.Column("origin", sa.String(40), nullable=True),
    )
    op.create_index("ix_dataset_records_dataset_id", "dataset_records", ["dataset_id"])
    op.create_index("ix_dataset_records_normalized_content", "dataset_records",
                    ["normalized_content"])
    op.create_table(
        "threat_indicators",
        *_provenance_columns(),
        sa.Column("indicator_type", sa.String(40), nullable=True),
        sa.Column("value", sa.Text(), nullable=True),
        sa.Column("normalized_value", sa.Text(), nullable=True),
        sa.Column("category", sa.String(60), nullable=True),
        sa.Column("domain", sa.String(255), nullable=True),
        sa.Column("evidence_url", sa.Text(), nullable=True),
        sa.Column("extra_json", sa.Text(), nullable=True),
    )
    op.create_index("ix_threat_indicators_value", "threat_indicators", ["value"])
    op.create_index("ix_threat_indicators_normalized_value", "threat_indicators",
                    ["normalized_value"])
    op.create_index("ix_threat_indicators_domain", "threat_indicators", ["domain"])
    op.create_table(
        "verified_domains",
        *_provenance_columns(),
        sa.Column("domain", sa.String(255), nullable=True),
        sa.Column("category", sa.String(60), nullable=True),
        sa.Column("tranco_rank", sa.Integer(), nullable=True),
    )
    op.create_index("ix_verified_domains_domain", "verified_domains", ["domain"])
    op.create_table(
        "phishing_urls",
        *_provenance_columns(),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("domain", sa.String(255), nullable=True),
        sa.Column("target", sa.String(200), nullable=True),
        sa.Column("evidence_url", sa.Text(), nullable=True),
    )
    op.create_index("ix_phishing_urls_url", "phishing_urls", ["url"])
    op.create_index("ix_phishing_urls_domain", "phishing_urls", ["domain"])
    op.create_table(
        "malware_urls",
        *_provenance_columns(),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("domain", sa.String(255), nullable=True),
        sa.Column("threat", sa.String(120), nullable=True),
        sa.Column("url_status", sa.String(40), nullable=True),
    )
    op.create_index("ix_malware_urls_url", "malware_urls", ["url"])
    op.create_index("ix_malware_urls_domain", "malware_urls", ["domain"])
    op.create_table(
        "brand_domains",
        *_provenance_columns(),
        sa.Column("brand", sa.String(160), nullable=True),
        sa.Column("domain", sa.String(255), nullable=True),
        sa.Column("category", sa.String(60), nullable=True),
    )
    op.create_index("ix_brand_domains_domain", "brand_domains", ["domain"])
    op.create_table(
        "scam_patterns",
        *_provenance_columns(),
        sa.Column("category", sa.String(80), nullable=True),
        sa.Column("risk_level", sa.String(20), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("payload_json", sa.Text(), nullable=True),
    )
    op.create_index("ix_scam_patterns_category", "scam_patterns", ["category"])
    op.create_table(
        "scam_messages",
        *_provenance_columns(),
        sa.Column("text", sa.Text(), nullable=True),
        sa.Column("normalized_text", sa.Text(), nullable=True),
        sa.Column("label", sa.String(20), nullable=True),
        sa.Column("language", sa.String(20), nullable=True),
        sa.Column("category", sa.String(80), nullable=True),
        sa.Column("origin", sa.String(40), nullable=True),
    )
    op.create_index("ix_scam_messages_normalized_text", "scam_messages",
                    ["normalized_text"])
    op.create_table(
        "model_versions",
        sa.Column("id", sa.String(160), primary_key=True),
        sa.Column("name", sa.String(120), nullable=True),
        sa.Column("version", sa.String(40), nullable=True),
        sa.Column("algorithm", sa.String(120), nullable=True),
        sa.Column("feature_set", sa.Text(), nullable=True),
        sa.Column("artifact_path", sa.Text(), nullable=True),
        sa.Column("model_size_bytes", sa.Integer(), nullable=True),
        sa.Column("training_rows", sa.Integer(), nullable=True),
        sa.Column("metrics_json", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
    )
    op.create_index("ix_model_versions_name", "model_versions", ["name"])
    # NOTE: prediction_logs gains kb_version + threat_snapshot_version in 0002.
    op.create_table(
        "prediction_logs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("input_type", sa.String(20), nullable=True),
        sa.Column("verdict", sa.String(20), nullable=True),
        sa.Column("risk_score", sa.Float(), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("indicators_json", sa.Text(), nullable=True),
        sa.Column("model_version", sa.String(80), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )
    op.create_table(
        "update_history",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("source", sa.String(120), nullable=True),
        sa.Column("status", sa.String(40), nullable=True),
        sa.Column("version", sa.String(40), nullable=True),
        sa.Column("record_count", sa.Integer(), nullable=True),
        sa.Column("sha256", sa.String(80), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    for table in ("update_history", "prediction_logs", "model_versions",
                  "scam_messages", "scam_patterns", "brand_domains",
                  "malware_urls", "phishing_urls", "verified_domains",
                  "threat_indicators", "dataset_records", "datasets"):
        op.drop_table(table)
