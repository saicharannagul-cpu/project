# DIGITAL KAVACH — MODEL ARCHITECTURE (AS-BUILT + RECOMMENDED)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29

## 1. As-built pipeline (verified by source trace)

```
User input (CLI: main.py scan/batch | UI: app.py)
  └─ RiskEngine.scan(value, type∈{auto,url,message,qr}, sender?)
       ├─ _validate_scan_input (type + length caps: msg 50k, url 8k, qr 50k)
       ├─ auto-route: upi://→QR | http(s)/www/bare-domain→URL | else→message
       ├─ URL path: URLDetector.analyse
       │    ├─ normalize_url, host/registered_domain parse
       │    ├─ ThreatIndex.lookup (verified_phishing / malware / unverified)
       │    ├─ DomainDetector.analyse (Tranco, verified-domains, BrandImpersonationDetector,
       │    │   brand_model[optional], fake-gov, lure lexicon, random-label)
       │    ├─ URL structure signals (7 rules + ip-literal)
       │    └─ url_model[optional] → ml_score (suppressed if bare-homepage or popular-domain)
       ├─ Message path: MessageDetector.analyse
       │    ├─ ScamPatternEngine (20 KB patterns + 594 imported rules, capped) + guards
       │    ├─ message_model[optional] → ml_score (threshold 0.75 → signal w20)
       │    ├─ category_model[optional] → category_prediction (never scored)
       │    ├─ embedded URLs (≤20): full URLDetector each, re-grouped as embedded_url
       │    ├─ 5 deterministic convergence rules + e-challan + brand-link cross-checks
       │    └─ sender assessment (informational, weight 0)
       ├─ QR path: upi://→analyse_upi_uri (param parse) | URL-like→scan_url | text→scan_message
       └─ _combine → _dimensions (message/domain/sender=0/verified) → weighted score
            + floors (critical-patterns 78, high-risk+corroboration 30, fake-gov 80, lure-combo 35)
            → EvidenceAggregator.aggregate → verdict {SCAM,SUSPICIOUS,SAFE,UNVERIFIED}
            → explanation, confidence (heuristic), action, dimensions, model_outputs
            → optional SQLite prediction log (no raw text)
```

**Strengths (verified):** offline-by-design; typed outputs; graceful degradation; double-count guards; category-never-scores; sender-never-scores; honest uncalibrated labelling; per-detector exception boundaries.

**Weaknesses (see gaps):** binaries missing; 4-way verdicts not 7-way; uncalibrated; thresholds unmeasured; single `model_version` string; no per-signal timestamps/versions.

## 2. As-built model inventory

| Role | Family (as trained) | Features | Status on clean clone |
|---|---|---|---|
| url_model | HistGradientBoosting (selected among LR/RF/HGB/LGBM) | 34 URL-string (code) vs 30 (committed meta) | inert (no binary + schema drift) |
| message_model | LinearSVC word-TFIDF (selected among 4) | word/char TF-IDF + KB-taxonomy union | inert (no binary) |
| brand_model | LogReg char-TFIDF | char 3–5g on domains | inert (no binary); synthetic-trained |
| category_model | LogReg char-TFIDF + KB | char TF-IDF + KB union | unshipped (no meta/binary) |

Non-ML engines (correctly not called models): ScamPatternEngine, imported-rule adapter, BrandImpersonationDetector (deterministic), lure lexicon, convergence rules, ThreatIndex (reputation service), UPI parser (evidence adapter).

## 3. Recommended architecture (evolution, not rewrite)

**Keep:** 4 roles + deterministic engines + ThreatIndex + EvidenceAggregator as the single decision boundary.
**Change:**
1. 7-way verdicts (GAP-009) with `verdict_basis` (which evidence classes present/missing).
2. Typed `ModelOutput {name, version, score, calibrated, applicability, latency_ms}` per role; aggregator consumes these, never raw details.
3. Per-signal `{ts, source_version}` (KB version, feed snapshot id, model version).
4. Calibration layer (stage 2, post-corpora): per-model Platt/isotonic + aggregator logistic; ECE reported.
5. Threshold policy file (`thresholds_v{n}.json`) with per-input-type cutoffs + validation report ref.
6. Optional enrichment adapters (all OFF by default, explicit consent, timeouts): redirect-unroller, RDAP age, DNS, TLS — each returns `Enrichment {available, ms, findings[]}` and can only add bounded suspicious weight, never SAFE.
7. Evidence adapters (offline, recommended stage 1): QR-image decode, email parser (headers/auth), APK manifest parser, attachment metadata, phone-number normaliser (no reputation scoring without data).

**Why not 20 models:** per JUSTIFICATION report, only 2 new ML roles are conditionally justified (stage 2); the rest are adapters/rules/reputation. Adding redundant ML roles would increase maintenance, data needs, and correlated-error risk without measurable gain.

## 4. Inference budget (recommended SLOs; measure in stage 1)

- Single scan p95 < 800 ms cold (incl. ThreatIndex load amortised), < 150 ms warm; batch ≥ 50 rows/s rules-only.
- Memory < 1.5 GB with full Tranco (or lazy-load to < 600 MB).
- Model timeouts: 2 s per role, fail-open to rules with `ANALYSIS_DEGRADED` flag (never low-risk).

## 5. Failure semantics (required)

| Condition | Verdict | Score | Log |
|---|---|---|---|
| Empty/whitespace | INVALID_INPUT | — | yes (no content) |
| Over-limit | INVALID_INPUT (or truncate+flag, documented) | — | yes |
| Detector exception | ANALYSIS_FAILED (retryable hint) | — | yes |
| All models missing, rules silent | UNVERIFIED | 0 | yes |
| Rules silent + allowlist + guards | SAFE_WITH_SUFFICIENT_EVIDENCE | low | yes |
| Rules silent, no allowlist | UNVERIFIED (message) / UNVERIFIED (URL) | 0–low | yes |
| Any model error | signal omitted + uncertainty note | unaffected | yes |

*A model failure must never lower risk; absence of indicators must never assert safety.* The current code already satisfies the first; the second requires the 7-way change.

---
*Design document; no code modified.*
