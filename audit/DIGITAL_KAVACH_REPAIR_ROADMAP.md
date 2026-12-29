# DIGITAL KAVACH — REPAIR ROADMAP (FILE-BY-FILE, GATED)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29
**Rule:** NO implementation until owner approval (Phase 10). This roadmap is instructions + acceptance criteria only.

## Stage 0 — Owner approval (gate)

- Review all 17 audit deliverables; approve/defer each stage; assign data owners. **Exit:** signed approval note.

## Stage 1 — Safety & correctness (S/M, no new data needed)

| # | File(s) | Change | Gap | Acceptance |
|---|---|---|---|---|
| 1.1 | `requirements.txt` + new `requirements.lock` | pin + hashes; split dev/ML extras | GAP-007/036 | reproducible `pip freeze`; `pip-audit` clean; CI uses lock |
| 1.2 | `detection/evidence_aggregator.py`, `detection/risk_engine.py`, `app.py`, `main.py` | 7-way verdicts + INVALID/FAILED + updated ACTIONS | GAP-009 | verdict-matrix test green; docs updated |
| 1.3 | `main.py` | batch `--max-rows`, size cap, `--output-jsonl`, `--redact` | GAP-010, SGAP-10 | oversized rejected; JSONL streams; redaction test |
| 1.4 | `app.py`, `docs/STREAMLIT_UI.md` | bind-local default docs; `DK_UI_TOKEN` gate; textarea maxlength | GAP-011 | token test; cap test |
| 1.5 | `scripts/collect_data.py`, `scripts/clean_data.py`, `scripts/update_intelligence.py` | zip member count/size guards | SEC-04 | bomb-fixture rejected |
| 1.6 | `database/repository.py`, `scripts/update_intelligence.py` | table-identifier allowlist + quoting | GAP-016 | injection-name test raises |
| 1.7 | `scripts/evaluate_models.py` | reuse `load_model()` (hash path) | GAP-034 | tampered-binary eval fails |
| 1.8 | `.github/workflows/train-models.yml` | add `category` choice | GAP-039 | YAML assertion test |
| 1.9 | `scripts/update_intelligence.py` | history append (not id=1 replace) | GAP-040 | two updates → two rows |
| 1.10 | `scripts/update_intelligence.py` | tiered minimum-row gates + `--min-rows` | GAP-015 | small-valid accepted w/ warning; corrupt rejected |
| 1.11 | `features/text_features.py` | unify zero-width stripping in `normalize_message` | ML-7 | ADV-09 green |
| 1.12 | `.github/workflows/` | consolidate test workflows; add audit+perf-smoke jobs | GAP-012 | one canonical suite; matrix doc'd |
| 1.13 | `datasets/redaction.py` (new), `database/repository.py`, `main.py` | PII redaction at log/echo boundaries | P-01/02 | redaction unit tests (en/hi/mr) |
| 1.14 | `database/connection.py`, `scripts/backup_database.py` | 0600 perms; encryption guidance docs | GAP-014 | perm test; `docs/PRIVACY.md` |
| 1.15 | `scripts/healthcheck.py` | canary scans (6-case fixture) | GAP-033 | canary fail → healthcheck fail |
| 1.16 | `scripts/train_models.py`, `models/training/train_all.py` | loud skip (non-zero/explicit flag) for category | GAP-021 | skip surfaced in summary + exit signal |

## Stage 2 — Trust & operations (M, minimal new data)

| # | File(s) | Change | Gap | Acceptance |
|---|---|---|---|---|
| 2.1 | `models/prediction.py`, `models/release_manager.py`, `trusted_keys/` (new) | Ed25519 artifact+KB verification; `--strict` | GAP-008, SEC-02/11 | tamper/wrong-key/unsigned tests |
| 2.2 | `database/` + `alembic/` (new) | migrations; preserve logs/history | GAP-013 | upgrade test preserves data |
| 2.3 | `scripts/local_monitor.py`, `scripts/drift_report.py` (new) | drift + frozen-set re-eval + thresholds | GAP-017 | shift fixture flagged |
| 2.4 | `scripts/benchmark.py` (new), `tests/test_performance_smoke.py` | harness + CI smoke + concurrency test | PERF, GAP-037 | SLOs reported; 8-thread green |
| 2.5 | `tests/test_benchmark_suite.py` + `audit/benchmark_cases.json` | 52-case suite executable | SUITE | baseline recorded (rules-only + models) |
| 2.6 | `tests/test_adversarial.py` | ADV-01..20 | ADV | bypass-rate reported |
| 2.7 | `docs/` | changelog + runbook consolidation + IR plan + privacy doc | I-19/20, SGAP-17 | docs review signed |
| 2.8 | `knowledge_base/` | alias expansion + lure-lexicon cleanup + 10 taxonomy-v2 patterns (synthetic-labelled) | I-16/17/18 | KB audit tests green |
| 2.9 | adapters (new `evidence_adapters/`) | QR-image decode + email parser (stage 1 adapters) | GAP-027, U-01/03 | adapter unit + adversarial tests |

## Stage 3 — Data & measurement (L, gated on corpora — GAP-003)

| # | Work | Gap | Acceptance |
|---|---|---|---|
| 3.1 | Validation corpora (messages + temporal URLs + benign + lookalikes) with licence/PII/sign-off | GAP-003 | approval records + audit JSONs |
| 3.2 | Re-train all roles on current schemas; publish signed release + SBOM | GAP-001/006 | `status --strict` green; release manifest |
| 3.3 | Threshold report + `thresholds_v1.json` + per-language analysis | GAP-019/032 | guard tests green |
| 3.4 | Calibration (per-model + aggregator) + ECE report; or documented heuristic rename | GAP-018 | reliability curves / label fix |
| 3.5 | Category promotion (if families suffice) or documented deferral | GAP-004 | metadata+report or ADR |
| 3.6 | Brand rebuild on real pairs or ML retirement to deterministic-only | GAP-005 | real-pair eval or ADR |
| 3.7 | Tranco demotion to eval-only; verified-benign training set | GAP-020 | label audit green |
| 3.8 | Full benchmark + adversarial + perf runs; drift baseline | SUITE/ADV/PERF | reports committed |
| 3.9 | Host acceptance evidence (Windows/backup/restore/rollback/SMTP/dashboard) | GAP-035 | signed checklists + logs |

## Stage 4 — Conditional expansion (gated on stage-3 metrics)

- `offer_fraud` ML (investment+job) only if data minimums met + TF-IDF beats rules by ≥5 F1 pts on frozen test.
- APK/attachment adapters (manifest/metadata only; never execute).
- Phone normaliser (no scoring). No voice/deepfake/transaction/malware-behaviour ML (rejected — see JUSTIFICATION).

## Dependency graph (critical path)

`Owner approval → Corpora (3.1) → Re-train (3.2) → Threshold/Calib (3.3/3.4) → Benchmarks (3.8) → Release (3.2 signed) → Host acceptance (3.9) → Re-audit → PRE-PRODUCTION decision`. Stages 1–2 proceed in parallel with 3.1.

## Effort sketch (engineering weeks, excluding data collection/annotation)

Stage 1: ~3–4 wks · Stage 2: ~4–6 wks · Stage 3 eng: ~3–4 wks (data: months) · Stage 4: as scoped.

---
*Roadmap document; no implementation performed (Phase 10 STOP respected for source/training/DB; only audit docs created).*
