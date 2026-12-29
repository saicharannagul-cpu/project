# DIGITAL KAVACH — 10-PHASE PRODUCTION-READINESS ROADMAP

**Basis:** 120 findings across 352 dimensions (see `DIGITAL_KAVACH_MASTER_GAP_ANALYSIS.md`, `DIGITAL_KAVACH_340_PLUS_AUDIT_MATRIX.md`, `DIGITAL_KAVACH_PRODUCTION_READINESS.md`)
**Baseline commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Roadmap date:** 2026-12-29
**Goal:** take the verdict from **DEVELOPMENT → PRE-PRODUCTION → PRODUCTION-READY WITH DOCUMENTED LIMITATIONS**, closing all 14 readiness gates.
**Rule:** each phase has an explicit **exit gate**. No phase starts until the previous gate is signed. No production claims until Phase 10 gate is green.

---

## 0. How this roadmap is organized

- **10 implementation phases**, each with: objective → gaps closed → file-by-file tasks → tests → acceptance/exit gate → effort → risks/rollback.
- **Section 11:** the **target (best-practice) file structure** — what the repo looks like when done, what moves, what is new, and why.
- **Section 12:** traceability matrix (every P0/P1 gap → phase), timeline, team, and operating cadence.

> Scope discipline: this roadmap delivers **0 new ML models in Phases 1–3**, **rebuilt existing 4 roles in Phase 4**, **1 conditional ML role (`offer_fraud`) in Phase 5 only if data gates pass**, plus offline evidence adapters. All rejected models from `NEW_MODEL_JUSTIFICATION.md` stay rejected.

---

## PHASE 1 — Foundation & Safety Hardening (repo hygiene + unsafe defaults)

**Objective:** make the current tree safe to operate and reproducible to install. No new data needed. No behaviour change to detection quality — only safety, caps, and correctness.

**Gaps closed:** GAP-007 (pins), GAP-009 (7-way verdicts), GAP-010 (batch caps), GAP-011 (UI defaults), GAP-012 (CI), GAP-016 (SQL identifiers), GAP-034 (eval hash path), GAP-039 (workflow category), GAP-040 (history append), GAP-015 (tiered update gates), GAP-021 (loud skip), SEC-04 (zip guards), SEC-12 (note), ML-7 (zero-width unify), GAP-036 (req split), GAP-038 partial (version file).

**File-by-file tasks:**

| # | File | Change |
|---|---|---|
| 1.1 | `requirements.in` (new) + `requirements.txt` (compiled, pinned+hashes) + `requirements-ml.txt` + `requirements-dev.txt` | split runtime/ML/dev; `pip-compile --generate-hashes`; remove unused `dnspython/python-whois/seaborn/imbalanced-learn` from runtime |
| 1.2 | `detection/evidence_aggregator.py` | implement 7-way verdicts: `SCAM, SUSPICIOUS, SAFE_WITH_SUFFICIENT_EVIDENCE, UNVERIFIED, INSUFFICIENT_EVIDENCE, INVALID_INPUT, ANALYSIS_FAILED`; add `verdict_basis`; keep score 0–100 |
| 1.3 | `detection/risk_engine.py` | route empty→`INVALID_INPUT`, exception→`ANALYSIS_FAILED`, silent+allowlist+guards→`SAFE_WITH_SUFFICIENT_EVIDENCE`, silent otherwise→`UNVERIFIED`/`INSUFFICIENT_EVIDENCE`; extend `ACTIONS` to 7; version the threshold set (`threshold_version`) |
| 1.4 | `main.py` | batch: `--max-rows` (default 10k), input-size cap, `--output-jsonl` streaming, `--redact` (default on); `status --strict` flag |
| 1.5 | `app.py` | textarea `max_chars`; docs default `streamlit run app.py --server.address 127.0.0.1`; optional `DK_UI_TOKEN` gate; surface `localized_hint` |
| 1.6 | `datasets/zip_safety.py` (new) + `scripts/collect_data.py`, `scripts/clean_data.py`, `scripts/update_intelligence.py` | central `safe_extract_member()` with member-count/size/ratio caps; all ZIP reads go through it |
| 1.7 | `database/repository.py`, `scripts/update_intelligence.py` | `_TABLE_ALLOWLIST` + quoted identifiers in `bulk_replace`/`insert_rows` |
| 1.8 | `scripts/evaluate_models.py` | replace direct `joblib.load` with `models.prediction.load_model()` |
| 1.9 | `.github/workflows/train-models.yml` | add `category` to task choices |
| 1.10 | `scripts/update_intelligence.py` | history **append** (remove `id:1` replace); tiered minimum-rows (`--min-rows`, warn vs reject) |
| 1.11 | `models/training/train_all.py`, `scripts/train_models.py` | loud category skip: summary flag + distinct exit signal + report |
| 1.12 | `.github/workflows/tests.yml` (+ delete `python-tests.yml`) | single canonical suite; add `pip-audit`, `gitleaks`, workflow-lint jobs |
| 1.13 | `features/text_features.py` | move zero-width stripping into `normalize_message()` (single path) |
| 1.14 | `VERSION` (new) + `CHANGELOG.md` (new) | engine semver start `0.9.0`; changelog entries per phase |

**Tests to add:** verdict-matrix test (7 verdicts reachable); batch cap/stream/redact tests; zip-bomb fixture test; SQL-identifier rejection test; tampered-eval test; workflow-YAML assertion; zero-width test (ADV-09); UI cap/token tests.

**Exit gate P1:** `pip install` from lock reproduces `pip freeze`; all new tests green on ubuntu+windows CI; `status --strict` reports expected-vs-found per role; CHANGELOG updated.
**Effort:** ~3–4 eng-weeks. **Rollback:** revertible per-commit; no data migration.

---

## PHASE 2 — Trust, Integrity & Privacy Foundations

**Objective:** artifacts and knowledge become tamper-evident; PII handling hardened; database becomes migratable.

**Gaps closed:** GAP-008 (signing), SEC-02/SEC-11 (artifact+KB integrity), GAP-013 (migrations), GAP-014 (encryption/perms), P-01/02/04/05/06 (redaction, retention, deletion, backup), GAP-024 (retention policy), GAP-025 partial (versions in output), I-02/03/04 (per-model/KB/snapshot versions).

**File-by-file tasks:**

| # | File | Change |
|---|---|---|
| 2.1 | `trusted_keys/` (new) + `models/signing.py` (new) | Ed25519 verify (`*.sig` sidecars); `load_model(..., require_signature=strict)`; key-rotation doc |
| 2.2 | `scripts/sign_release.py` (new), `scripts/verify_release.py` (new) | sign/verify models + KB + thresholds; wired into release job |
| 2.3 | `models/release_manager.py` | manifests include signatures + signer id; rollback verifies before staging |
| 2.4 | `knowledge_base/` | add `KB_VERSION`, `kb_manifest.json` (hashes per file); detectors load version into outputs |
| 2.5 | `detection/__init__.py`, `detection/risk_engine.py` | `RiskResult`: per-model `{name,version,score,calibrated,applicability,latency_ms}`, `kb_version`, `threat_snapshot_version`, per-signal timestamps |
| 2.6 | `datasets/redaction.py` (new) | phone/UPI/amount/OTP/ID redactors (en/hi/mr numerals); applied in `log_prediction` + batch echo |
| 2.7 | `database/connection.py`, `scripts/backup_database.py`, `scripts/restore_database.py` | 0600 file modes; encrypted-volume guidance; backup manifest with hashes |
| 2.8 | `alembic/` (new) + `alembic.ini` | revision chain from current schema; `upgrade`/`downgrade`; backup-before-migrate |
| 2.9 | `scripts/prune_prediction_logs.py`, `docs/PRIVACY.md` (new) | retention policy (default 90d), `--delete-id`, scheduled-prune examples (cron/Task Scheduler) |
| 2.10 | `docs/KEY_CEREMONY.md` (new) | key generation, storage, rotation, revocation, incident handling |

**Tests:** tampered/wrong-key/unsigned fixtures (strict refuses, default warns); KB-tamper test; migration upgrade/downgrade with data preservation; redaction unit tests (en/hi/mr/hi-en); perm tests.
**Exit gate P2:** strict-mode load refuses unsigned/tampered fixtures; migration test preserves logs+history; redaction tests green; key ceremony doc signed.
**Effort:** ~3–4 eng-weeks. **Rollback:** signatures additive (non-strict default); migrations reversible to this baseline.

---

## PHASE 3 — Data Foundation (the critical path)

**Objective:** replace synthetic-only evidence with governed, human-reviewed corpora. This phase is mostly **data + legal + annotation**, not code — and it blocks all quantitative claims in Phase 4.

**Gaps closed:** GAP-003 (validation corpora), GAP-002 (message evidence), GAP-005 data half (lookalike pairs), GAP-020 data half (verified-benign set), GAP-030 (guard expansion data), I-16/17/18 (alias/lure/indicator depth data), ML-1/2/4/5/6 (language coverage), taxonomy v2 examples.

**Deliverables (data, with provenance/licence/PII/sign-off each):**

| # | Corpus | Minimum bar | Location |
|---|---|---|---|
| 3.1 | Message validation corpus (independent, human-labelled) | ≥300 test rows each: en, hi, mr, hi-en (+ dev split); untouched test freeze; PII-reviewed | `data/validation/reviewed_messages.csv` + `approval.json` |
| 3.2 | Temporal URL benchmark | ≥150 phish + ≥150 benign in validation AND test windows; disjoint domains; time-ordered | `data/validation/reviewed_url_temporal.csv` + audit JSON |
| 3.3 | Verified-benign URL set (training negatives) | curated official + reviewed benign, non-Tranco; Tranco demoted to eval-only | `data/curated/verified_benign_urls.csv` |
| 3.4 | Real lookalike pairs | verified lookalike↔official pairs with provenance (no `.example` as positives) | `data/curated/lookalike_pairs.csv` |
| 3.5 | Hard negatives expansion | ≥200 reviewed legit messages (bank alerts, OTP warnings, statements, job comms) | `data/curated/hard_negatives.csv` |
| 3.6 | Taxonomy v2 patterns | 10 new patterns (romance, sextortion, family-emergency, BEC-text, charity, travel, rental, oauth-devicecode, session-theft, screenshot-pending) with synthetic-labelled starters + real-acquisition plan | `knowledge_base/` v2 + `docs/TAXONOMY_V2.md` |
| 3.7 | Offer-fraud longform set (conditional) | ≥500/class reviewed (investment_lure, job_lure, legit_other) + frozen test ≥150/class | `data/curated/offer_fraud.csv` (only if pursuing Phase 5 ML) |

**Code tasks:** extend `scripts/audit_datasets.py` (MinHash near-dup SGAP-12, label-noise report); per-source licence sign-off checklist; freeze manifests (hashes + sign-off) for test splits.
**Exit gate P3:** `audit_message_validation.py` + `audit_url_temporal_validation.py` pass on real data; approval records signed; test-freeze hashes recorded; legal sign-off filed. **No gate pass → Phases 4–5 quantitative work stays blocked (process enforced in CI for `release/**`).**
**Effort:** eng ~2 wks + data/legal/annotation months (parallel with Phases 1–2). **Rollback:** n/a (additive).

---

## PHASE 4 — Model Rebuild, Thresholds & Calibration

**Objective:** ship signed, current-schema models with measured operating points. Quantitative credibility is established here.

**Gaps closed:** GAP-001 (binaries via controlled run), GAP-004 (category ship/defer decision), GAP-005 model half (brand rebuild-or-retire), GAP-006 (schema sync), GAP-018 (calibration), GAP-019 (thresholds), GAP-022 (PR/ROC analysis), GAP-032 (per-language thresholds), M-14 (promotion policy).

**File-by-file tasks:**

| # | File | Change |
|---|---|---|
| 4.1 | `models/training/train_all.py` | verified-benign negatives (Tranco eval-only); current-schema re-train; per-language threshold search; calibration hooks |
| 4.2 | `policies/promotion_policy.yaml` (new) | metric gates (e.g. val FPR ≤5%, Tranco-holdout ≤10%, per-lang minimums, adversarial pass) → promote/block |
| 4.3 | `policies/thresholds_v1.json` (new) | versioned cutoffs per input-type (+ per-language where justified) with report refs |
| 4.4 | `scripts/calibrate_models.py` (new; supersedes single-model script) | Platt/isotonic per role + aggregator; ECE + reliability curves into reports |
| 4.5 | `models/saved/` | fresh `.joblib` + `.metadata.json` + `.calibration.json` + `.sig` for promoted roles; category ships only if family-coverage gate passes else ADR deferral |
| 4.6 | `docs/MODEL_CARDS.md` (new; one card per role) | intended use, data, metrics with CIs, limitations, FP/FN guidance |
| 4.7 | `data/reports/` | threshold report, calibration report, per-language/per-category slices |

**Decision records (must be written):** brand ML rebuild-vs-retire (ADR); category ship-vs-defer (ADR); transformer non-adoption rationale (simplest-justified).
**Exit gate P4:** promotion policy green on frozen sets; signed release candidate published to `models/releases/<rc>/`; model cards reviewed; `status --strict` green; per-language metrics with CIs committed.
**Effort:** ~3–4 eng-weeks post-data. **Rollback:** previous signed release restorable via tested rollback.

---

## PHASE 5 — Detection Depth (adapters + conditional ML)

**Objective:** close high-value input-coverage gaps with **offline adapters** (parsers/extractors), and train `offer_fraud` **only if** Phase 3/4 data gates pass.

**Gaps closed:** GAP-027 (QR decode), U-01/03 (email parse, QR image), U-05/06/07/13/14 partial (attachment/APK **metadata only**), U-18 partial (phone normaliser, no scoring), taxonomy-v2 detector wiring, conditional `offer_fraud`.

**File-by-file tasks:**

| # | File | Change |
|---|---|---|
| 5.1 | `evidence_adapters/` (new pkg): `qr_image.py`, `email_parser.py`, `attachment_meta.py`, `apk_manifest.py`, `phone_number.py`, `base.py` (typed `AdapterOutput`, timeouts, size caps, truncation signals) | offline-only; QR→string→existing scan; email headers+auth-received (verify marked `auth_unverified_offline`); APK manifest perms/intents (NEVER install/execute); Office/PDF metadata + macro flag; phone E.164-ish normalise + sender-type (NO score) |
| 5.2 | `detection/risk_engine.py` | route new input types (`email`, `qr_image`, `file_meta`) through adapters → existing detectors; fuse adapter signals as bounded suspicious weight only |
| 5.3 | `main.py`, `app.py` | new scan types + file-size caps + friendly errors |
| 5.4 | `models/training/train_offer_fraud.py` (new, CONDITIONAL) | TF-IDF+LogReg `offer_fraud` per JUSTIFICATION spec; only if ≥500/class + frozen test exist and TF-IDF beats rules by ≥5 F1 pts |
| 5.5 | `detection/message_detector.py` | wire taxonomy-v2 patterns + expanded guards/aliases; `offer_fraud` as descriptive-only signal (never verdict alone) |
| 5.6 | `knowledge_base/` | alias expansion (I-16), lure-lexicon cleanup (I-17), indicator depth (I-18) |

**Hard prohibitions:** no email sending, no link visiting, no attachment execution, no APK install, no phone reputation scoring, no voice/deepfake/transaction/malware-behaviour ML (remain rejected).
**Tests:** per-adapter unit + malformed/oversized/malicious-file adversarial tests; E2E scan per new input type; `offer_fraud` eval (per-class P/R/F1, legit-ads FPR ≤3%).
**Exit gate P5:** all adapters green incl. adversarial files; `offer_fraud` shipped-with-metrics or formally deferred by ADR; taxonomy-v2 patterns tested.
**Effort:** ~4–5 eng-weeks. **Rollback:** adapters additive; disable via input-type flag.

---

## PHASE 6 — Evaluation, Adversarial & Performance Proof

**Objective:** prove detection quality, robustness, and speed with executable suites. This is the **measurement phase** — no new detection logic.

**Gaps closed:** SUITE (52→120 cases), ADV-01..20, ML-3/5/6/9/10 (multilingual slices), PERF-01..08 + dims 308–310 (benchmarks), GAP-037 (concurrency), GAP-033 (canary), SGAP-01/05/06/09 (empirical answers).

**File-by-file tasks:**

| # | File | Change |
|---|---|---|
| 6.1 | `benchmarks/cases.json` (new; from REAL_WORLD_TEST_SUITE spec, expanded to 120) + `tests/test_benchmark_suite.py` | per-case verdict/evidence/latency; per-category recall, N-* FPR, B-* unknown-rate |
| 6.2 | `tests/test_adversarial.py` (new) | ADV-01..20 incl. homoglyph matrix, typosquat distances, ReDoS canary with time budget, KB/model tamper |
| 6.3 | `tests/test_multilingual.py` (new) | mr-Latn, code-switch, transliteration, per-language confusion slices |
| 6.4 | `scripts/benchmark.py` (new) | cold-start, warm p50/p95 (200-case fixture), peak RSS, Tranco-load split-out, 8-thread concurrency |
| 6.5 | `features/` + `database/` | implement measured fixes ONLY if benchmarks demand: `load_kb` cache, Tranco lazy/trim decision (I-22/PERF-01), ThreatIndex indexed lookup (PERF-02) |
| 6.6 | `scripts/healthcheck.py` | embed 6-case canary (GAP-033) |
| 6.7 | `data/reports/` | benchmark report, adversarial report (bypass-rate), perf report, SLO ratification |

**Exit gate P6:** benchmark FPR/recall within promotion policy; adversarial 0-bypass except documented ADV-08/d3; warm p95 + RSS within ratified SLOs; concurrency green; reports committed.
**Effort:** ~3 eng-weeks. **Rollback:** n/a (measurement + bounded perf fixes).

---

## PHASE 7 — MLOps, Release Engineering & Monitoring

**Objective:** make releases boring and degradation visible. Promotion becomes policy-driven, not opinion-driven.

**Gaps closed:** M-09..M-15, GAP-017 (drift/regression), GAP-021 (done P1, wired here), GAP-023 (status unify), GAP-038 (semver/changelog — completed), I-06 (review queue), I-08 (feedback loop), I-05 (score waterfall).

**File-by-file tasks:**

| # | File | Change |
|---|---|---|
| 7.1 | `scripts/drift_report.py` (new) | score/verdict/indicator distributions vs baseline; frozen-set re-eval; alert thresholds |
| 7.2 | `scripts/local_monitor.py` | integrate drift + promotion-policy re-check + alert output |
| 7.3 | `models/releases/` | semver per role (`url-v1.2.0`…), CHANGELOG per role, signed manifests, retention policy |
| 7.4 | `main.py status` | unified expected-vs-found, drift summary pointer, `status --strict` release-gate mode |
| 7.5 | `review/` (new, local) | human-review queue: `queue.jsonl` + `review_cli.py` (confirm/override → labelled outcomes for future training, with consent) |
| 7.6 | `app.py` + `main.py` | user feedback capture (FP/FN report → review queue); score-waterfall explanation view (I-05) |
| 7.7 | `.github/workflows/` | release pipeline: build → verify signatures → run suites → publish signed bundle + SBOM → attach CHANGELOG |
| 7.8 | `docs/OPERATIONS.md` (new; consolidates runbook) | cadence: weekly feed refresh, quarterly model review, annual corpus refresh; RTO/RPO |

**Exit gate P7:** drift fixture flagged in CI; release pipeline produces signed bundle+SBOM from clean checkout; review-queue round-trip tested; ops cadence doc signed.
**Effort:** ~3–4 eng-weeks. **Rollback:** release pipeline additive; old manual flow retained one cycle.

---

## PHASE 8 — Security, Privacy & Compliance Gates

**Objective:** close remaining SEC/P findings and prove them with gates, drills, and docs.

**Gaps closed:** SEC-01..12 residual, P-01..06 residual, GAP-014 (done P2, verified here), SGAP-10/14 (verified), SGAP-17 (IR plan), I-07 (evidence export), I-19/20/21 (docs).

**File-by-file tasks:**

| # | File | Change |
|---|---|---|
| 8.1 | CI security jobs | `pip-audit` block HIGH/CRIT; `bandit`/`semgrep` baseline block-new-HIGH; `gitleaks`; SBOM upload |
| 8.2 | `scripts/export_incident_bundle.py` (new) | redacted JSON+PDF evidence bundle for 1930/cybercrime.gov.in (I-07) with hash manifest |
| 8.3 | `scripts/backup_database.py`, `scripts/restore_database.py` | scheduled examples; restore drill procedure; encrypted-backup option |
| 8.4 | `docs/INCIDENT_RESPONSE.md` (new) | false-negative-with-loss playbook: triage, evidence, notification, post-mortem, model-quarantine |
| 8.5 | `docs/SECURITY_MODEL.md` (new) | threat model: trusted (operator host, keys) vs untrusted (inputs, feeds, artifacts-without-sig); residual risks |
| 8.6 | `docs/PRIVACY.md` (update from P2) | RoPA table, retention, deletion, backup confidentiality, memorisation note (P-03 check results) |
| 8.7 | `docs/abr/` ADRs | brand/category/transformer/TLS-offline/API-deferral decisions recorded |

**Tests/drills:** security-gate suite; backup→corrupt→restore drill; incident-tabletop walkthrough record.
**Exit gate P8:** all security gates green; restore drill log signed; IR tabletop completed; model-memorisation spot-check filed (P-03).
**Effort:** ~2–3 eng-weeks. **Rollback:** n/a (gates + docs + additive scripts).

---

## PHASE 9 — Pre-Production Hardening & Acceptance

**Objective:** prove the system on the **deployment host** (not just CI) under realistic load. This is the UAT + acceptance phase.

**Gaps closed:** GAP-035 (Windows acceptance), backup/rollback/SMTP/dashboard evidence, dims 299/300/308–310/322/324 (DR, load/stress, deployment validation, operator docs), SGAP-16 (a11y pass), I-09/10 (batch UX, canary — verified).

**Tasks:**

| # | Activity | Evidence |
|---|---|---|
| 9.1 | Clean-install drill (Windows + Linux, Python 3.11/3.12) from signed bundle | timed logs + `status --strict` outputs |
| 9.2 | Backup/restore/rollback drill on host | before/after hashes + signed checklist |
| 9.3 | Load/stress: 10k-row batch, 8-thread scans, 50k-char worst-cases | perf report vs SLOs; no OOM/errors |
| 9.4 | Threat-intel refresh cycle on host (incl. partial-feed warning path) | `last_update.json` + staleness check |
| 9.5 | Operator UAT: 30-case blind set (mixed scam/legit/unknown, en/hi/mr/hi-en) | per-case verdict review; FP/FN debrief |
| 9.6 | Accessibility + language pass (UI labels, localized hints, error clarity) | a11y checklist |
| 9.7 | Docs freeze: operations runbook, model cards, changelog, known-limitations | versioned `docs/release/v1.0/` snapshot |
| 9.8 | Go/no-go review | signed decision record listing residual risks |

**Exit gate P9 (PRE-PRODUCTION):** all 9.1–9.8 evidence filed; 0 open P0/P1; P2/P3 have owners+dates; go/no-go signed **GO**. Any P0/P1 → fix in-place, re-run affected gates.
**Effort:** ~2–3 weeks incl. scheduling. **Rollback:** pre-production is still non-production; rollback = stay on RC, fix, re-gate.

---

## PHASE 10 — Production Release & Continuous Improvement

**Objective:** cut the production release and operate it honestly: measured, monitored, and continuously improved.

**Gaps closed:** all residual — this phase converts gates into **operating practice** and delivers the final readiness declaration.

**Tasks:**

| # | Activity | Detail |
|---|---|---|
| 10.1 | Sign + publish `v1.0.0` | signed bundle + SBOM + CHANGELOG + model cards + KB manifest; checksums published; provenance (SLSA-style build attestation if available) |
| 10.2 | Declare readiness | `docs/RELEASE_READINESS.md` updated to **PRODUCTION-READY WITH DOCUMENTED LIMITATIONS** with gate-evidence links; limitations section enumerates every residual (languages, input types, offline intel bounds) |
| 10.3 | Operate the cadence | weekly feed refresh + validation; quarterly model/drift review; annual corpus refresh; ADV + benchmark re-run per release |
| 10.4 | Feedback loop live | FP/FN reports → review queue → labelled outcomes → training backlog (consent + PII review at each step) |
| 10.5 | SLO dashboard (local) | cold/warm latency, verdict mix, drift status, feed freshness, DB size — from `local_monitor.py` + `drift_report.py` |
| 10.6 | Continuous improvement backlog | Stage-4 conditionals re-evaluated quarterly against data gates; rejected models stay rejected unless gates pass |
| 10.7 | Post-release audit (30/90 days) | re-run benchmark+adversarial+perf; publish delta report; file new gaps |

**Exit gate P10 (PRODUCTION-READY WITH DOCUMENTED LIMITATIONS):** release published + verified installs on both OSs; readiness doc signed; monitoring cadence demonstrated (≥2 weekly refresh cycles); 30-day audit scheduled. **This is the only point where production language is permitted.**
**Effort:** ~1–2 weeks + ongoing cadence. **Rollback:** signed previous release + tested rollback; IR plan active.

---

## 11. Target file structure (best practice for this repo)

**Principles:** (1) minimal churn — keep the package names operators/docs already use (`detection/`, `features/`, `models/`, `datasets/`, `database/`); (2) new capabilities get new homes (`evidence_adapters/`, `policies/`, `benchmarks/`, `review/`) instead of bloating existing files; (3) everything versioned, signed, and tested; (4) strict split: runtime vs ML-training vs dev dependencies.

```
digital-kavach/
├── README.md, CHANGELOG.md, VERSION, LICENSE (add)
├── requirements.in, requirements.txt          # pinned runtime + hashes
├── requirements-ml.txt, requirements-dev.txt
├── .env.example, pyproject.toml (new: tool config, pytest/coverage/bandit)
├── app.py, main.py                            # thin entry points (logic moves down, not up)
│
├── config/            # settings, logging (add range validation)
├── detection/         # detectors + risk_engine + evidence_aggregator (7-way)
├── features/          # url/domain/text feature extractors (pure, offline)
├── evidence_adapters/ # NEW: base.py, qr_image.py, email_parser.py,
│                      #      attachment_meta.py, apk_manifest.py, phone_number.py
├── models/
│   ├── prediction.py, signing.py (new), release_manager.py
│   ├── training/      # train_all.py, train_offer_fraud.py (conditional)
│   ├── evaluation/    # metrics.py, calibration.py (new), thresholds.py (new)
│   ├── saved/         # .joblib + .metadata.json + .calibration.json + .sig (git-ignored binaries; signed releases publish them)
│   └── releases/<ver>/  # signed manifests + CHANGELOG per role
├── datasets/          # registry, downloaders, validators, dedup, redaction.py (new), zip_safety.py (new)
├── database/          # models, connection, repository (+ alembic/ migrations)
├── threat_intelligence/ # collectors (unchanged scope: pull-only, separated classes)
├── knowledge_base/    # + KB_VERSION, kb_manifest.json + .sig; taxonomy v2
├── policies/          # NEW: promotion_policy.yaml, thresholds_v{n}.json
├── benchmarks/        # NEW: cases.json (120), adversarial.json (20), baselines/
├── review/            # NEW: queue.jsonl, review_cli.py (human review + feedback loop)
├── scripts/           # ops: collect/clean/train/evaluate/update + sign/verify,
│                      # benchmark, drift_report, export_incident_bundle, healthcheck (canary)
├── tests/             # + test_benchmark_suite, test_adversarial, test_multilingual,
│                      #   test_performance_smoke, test_signing, test_redaction, test_migrations
├── docs/
│   ├── OPERATIONS.md (consolidated runbook), SECURITY_MODEL.md, PRIVACY.md,
│   ├── INCIDENT_RESPONSE.md, KEY_CEREMONY.md, MODEL_CARDS.md, TAXONOMY_V2.md
│   ├── adr/           # architecture decision records
│   └── release/v1.0/  # frozen acceptance evidence snapshot
├── data/
│   ├── raw/ processed/ external/ synthetic/  # (unchanged roles)
│   ├── curated/       # NEW: verified_benign_urls, lookalike_pairs, hard_negatives, offer_fraud
│   ├── validation/    # reviewed_messages, reviewed_url_temporal + approval.json + freeze manifests
│   └── reports/       # machine outputs (threshold/calibration/benchmark/adversarial/perf/drift)
├── trusted_keys/      # NEW: release signing keys (public; private NEVER committed)
├── alembic/           # NEW: DB migrations
└── audit/             # this audit + roadmap (evidence trail, retained)
```

**Why not `src/` layout:** the repo's flat package layout is already imported across docs/tests/CI (`from detection...`). A `src/` migration adds churn with zero detection value. Revisit only if publishing to PyPI.
**Why not merge `features/` into `detection/`:** features are pure offline extractors shared by training and serving — keeping them separate prevents training/serving skew. Correct as-is.
**Why `evidence_adapters/` separate from `detection/`:** adapters transform new input modalities into strings the existing detectors already handle; they are independently testable, permission-capped, and never called "models".

---

## 12. Traceability, timeline & governance

### 12.1 Every P0/P1 gap → phase

| Gap | Phase | Gap | Phase |
|---|---|---|---|
| GAP-001 binaries | 4 (via 3 data) | GAP-014 encryption/perms | 2, verified 8 |
| GAP-002/003 corpora | 3 | GAP-015 update gates | 1 |
| GAP-004 category | 4 | GAP-016 SQL identifiers | 1 |
| GAP-005 brand | 3 data + 4 decision | GAP-017 drift | 7 |
| GAP-006 schema | 4 | GAP-018/019 calib/threshold | 4 |
| GAP-007 pins/SBOM | 1 | GAP-020 benign labels | 3 + 4 |
| GAP-008 signing | 2 | GAP-021 loud skip | 1 |
| GAP-009 verdicts | 1 | SEC-01..12 | 1–2, gates 8 |
| GAP-010 batch | 1 (+6 load proof) | P-01..06 | 2, verified 8 |
| GAP-011 UI | 1 (+9 a11y) | SGAP-01/05/06 (perf/security) | 6 empirical |
| GAP-012 CI | 1 | GAP-039/040 workflow/history | 1 |
| GAP-013 migrations | 2 | I-01..22 | spread 1–7 (backlog) |

### 12.2 Timeline (indicative; data is the long pole)

| Track | Wks 1–4 | Wks 5–8 | Months 3–5 | Month 6+ |
|---|---|---|---|---|
| Engineering | P1 → P2 | P5 adapters + P6 harnesses + P7 MLOps | P4 rebuild (post-data) → P6 measurement → P8 gates | P9 acceptance → P10 release |
| Data/legal | kickoff 3.1–3.7, annotation | review + freeze splits | sign-off (P3 gate) | quarterly/annual cadence |

### 12.3 Team & RACI (minimal viable)

- Eng lead (pipeline/detectors), ML eng (training/calibration), data lead (corpora/annotation/PII), security reviewer (gates/IR), release operator (host acceptance). Every gate needs a named signer.

### 12.4 Operating rules

1. One phase gate at a time; evidence over assertion.
2. Any new P0/P1 found mid-flight → halt, file gap, re-plan (same discipline as this audit).
3. Synthetic data is always labelled synthetic; never counted as validation.
4. Offline-first preserved: enrichment adapters stay optional, consented, bounded.
5. Production language banned until P10 gate.

---

## 13. Definition of done (production-ready with documented limitations)

All 14 readiness gates green (see `PRODUCTION_READINESS.md` §2) + signed v1.0.0 + published limitations + live monitoring cadence + scheduled 30/90-day re-audits. Anything less keeps the **DEVELOPMENT / PRE-PRODUCTION** label — honestly.

---
*Roadmap document. No source, model, database, or dependency changed to produce it. Awaiting owner approval before any implementation.*
