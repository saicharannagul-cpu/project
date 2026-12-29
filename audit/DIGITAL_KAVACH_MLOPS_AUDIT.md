# DIGITAL KAVACH — MLOPS AUDIT (training → release → monitor)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29

## 1. Pipeline map (verified)

```
collect_data.py → clean_data.py → audit_datasets.py → train_models.py/train_all.py
  → evaluate_models.py → update_intelligence.py → generate_reports.py
CI: tests.yml (test+audit) · train-models.yml (full pipeline on phase-6/8 + dispatch)
Release: archive_model_release.py / rollback_model_release.py + release_manager.py (hash manifests)
Monitor: healthcheck.py (structural) · local_monitor.py (counts) · prune_prediction_logs.py
```

## 2. Strengths (genuinely good)

- Grouped leakage-safe splits everywhere (domain/template/brand-family) with assertion guards.
- Label-semantics tests (PhiUSIIL flip, positive-class index, decision-margin orientation).
- Training provenance manifests (hashes, versions, seeds, source manifests with licences).
- Atomic artifact promotion (tmp + replace + backup).
- Model/schema compatibility guards at load (fail-safe to rules).
- Comparison JSONs per task with candidates, timings, sizes.
- Rollback primitives with pre-rollback snapshots + integrity checks.

## 3. Gaps

| ID | Gap | Sev | Ref |
|---|---|---|---|
| M-01 | Binaries missing; release unpublished | P0 | GAP-001 |
| M-02 | No validation corpora; metrics synthetic/historical | P0 | GAP-002/003 |
| M-03 | Schema drift (URL 30 vs 34) | P1 | GAP-006 |
| M-04 | Category role unshipped + train workflow omits it | P1/P3 | GAP-004/039 |
| M-05 | No signatures; hash self-referential | P1 | GAP-008 |
| M-06 | Unpinned deps break reproducibility | P1 | GAP-007 |
| M-07 | No drift/regression/calibration monitoring | P1 | GAP-017/018 |
| M-08 | Thresholds unmeasured | P2 | GAP-019 |
| M-09 | Silent-ish category skip (exit 0) | P1 | GAP-021 |
| M-10 | CI duplication; matrix confusion | P2 | GAP-012 |
| M-11 | No experiment tracker (manual comparison JSONs) | P3 | acceptable at this scale; revisit if team grows |
| M-12 | `evaluate_models.py` bypasses hash check | P2 | GAP-034 |
| M-13 | Release versioning date-strings, no changelog | P3 | GAP-038 |
| M-14 | No promotion policy (metric gates → promote/block) | P2 | add `promotion_policy.yaml` with FPR/recall floors |
| M-15 | No scheduled retraining/eval cadence | P2 | docs + cron guidance |

## 4. Recommended MLOps target (stage 1–2)

1. **Lock + sign:** lockfile/SBOM (GAP-007) + Ed25519 artifact + KB signing (GAP-008/SEC-11).
2. **Gates:** `promotion_policy.yaml` — e.g. message FPR ≤5% on validation + Tranco-holdout ≤10% + per-language minimums + adversarial ADV-01..19 pass → promote; else block with report.
3. **Registries:** `models/releases/<id>/` manifests (exists) + CHANGELOG + semver per role.
4. **Monitor:** drift report (score/verdict/indicator distributions vs baseline) + frozen-set re-eval + alert thresholds (GAP-017).
5. **Cadence:** weekly feed refresh (automated pull + validation), quarterly model review, annual corpus refresh.
6. **CI:** single test workflow (GAP-012), category in train choices (GAP-039), security gates (SEC §4), perf smoke (PERF §4).

## 5. Training strategy per role (concise; cf. NEW_MODEL_JUSTIFICATION)

- URL: keep HGB/LGBM comparison on URL-string features; fix labels (verified-benign negatives); re-tune thresholds; calibrate.
- Message: keep TF-IDF+LinearSVC/LogReg comparison + KB union; real corpora first; per-language thresholds.
- Brand: deterministic primary; retire or rebuild ML on real pairs.
- Category: ship only with sufficient families + full-coverage test (existing guards correct — keep).
- Offer-fraud (conditional s2): TF-IDF+LogReg, longform labels (see JUSTIFICATION).

*Simplest-justified principle respected throughout: no transformers/LLMs recommended — data scale and offline CPU budget don't justify them.*

---
*Audit document; no pipeline executed (no deps in sandbox).*
