# DIGITAL KAVACH — API & DATABASE AUDIT (dims 261–280 + E/K excerpts)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29

## 1. API surface (as-built: no REST API)

| Interface | Contract | Auth | Validation | Verdict |
|---|---|---|---|---|
| CLI `main.py scan/batch/status/...` | argparse; JSON stdout | none (local user) | type+length; batch uncapped (GAP-010) | 🟡 good for local; needs caps |
| Streamlit `app.py` | interactive UI | none (GAP-011) | UI-level + engine-level | 🟡 needs secure defaults |
| Python `RiskEngine.scan()` | `(value, type, sender?) → RiskResult` | n/a (library) | engine-level | ✅ clean, typed |
| REST/HTTP API | — | — | — | ⬜ U-36: none exists; all API-auth/versioning/timeout dims N/A |

**Recommendation:** Do NOT add a REST API for stage 1 (scope discipline; CLI+UI suffice for a local tool). If added later: versioned (`/v1/scan`), token auth, per-IP rate limits, request-size caps, OpenAPI schema, compatibility tests.

## 2. Database audit (SQLite + SQLAlchemy, 12 tables)

**Schema (models.py):** datasets, dataset_records, threat_indicators, verified_domains, phishing_urls, malware_urls, brand_domains, scam_patterns, scam_messages, model_versions, prediction_logs, update_history. Provenance mixin (source/confidence/verification/timestamps/version) on most — good design.

| Check | Result |
|---|---|
| WAL enabled | ✅ `PRAGMA journal_mode=WAL` |
| Transactions | ✅ context-manager commit/rollback; staging-then-swap update |
| Parameterisation | ✅ values bound; identifiers need allowlist (GAP-016) |
| Indexes | 🟡 key columns indexed (value/domain/normalized); no composite-query review |
| Migrations | 🔴 none (GAP-013) — `create_all` only |
| Backup/restore | 🟡 scripts + integrity checks; no schedule, no execution evidence |
| Retention | 🟡 manual prune; no automation (GAP-024) |
| Encryption | 🔴 plaintext (GAP-014) |
| Concurrency | 🟡 WAL + `check_same_thread=False` + timeouts; no test (GAP-037) |
| Seed data | 🟡 clean clone has empty DB; detectors fall back to KB/CSV (good) but DB-backed paths untested on clean clone |

**Notable design points:**
- `bulk_replace` raw-executemany (~100× faster than ORM for 40k rows) with honest comment — pragmatic, keep + add allowlist.
- `ThreatIndex.load` raw-SQL full-table read — fast enough today, unbounded tomorrow (PERF-02).
- `update_history.id=1` fixed-row upsert in staging (`INSERT OR REPLACE ... id:1`) destroys history (only latest kept) — file as GAP-040 (P3, CONFIRMED): use autoincrement append instead of replace; history loss hinders forensics.
- `model_versions` insert covers url/message/brand only — category omitted (same root as GAP-004).

## 3. Integration audit

- ThreatIndex fallback chain (DB → KB JSON → CSV) is robust for clean clones (strong).
- Feed ingestion (`ingest_publisher_feed`) keeps evidence classes separate (strong).
- E2E with populated DB + models is untested in CI (conditional paths) — needs seeded-fixture E2E (small synthetic DB fixture committed, clearly labelled).

## 4. Recommendations (ordered)

1. Alembic + preserve-logs migration policy (GAP-013).
2. Identifier allowlist (GAP-016) + history-append fix (GAP-040).
3. Seeded-fixture E2E test (tiny DB + toy models) for DB/model-present paths.
4. Backup schedule + restore drill evidence per release.
5. 0600 file perms + encryption decision (GAP-014).

---
*Audit document; no code or database modified.*
