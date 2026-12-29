# DIGITAL KAVACH — PERFORMANCE AUDIT (dims 173–177, 291–293, 308–310, 333–334)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29
**Method:** static analysis only — no benchmarks executed (sandbox lacks deps). All quantitative claims below are predictions to verify, not measurements.

## 1. Known measurements (from committed reports)

| Metric | Value | Source | Caveat |
|---|---|---|---|
| URL HGB inference | 11.69 ms / 1000 rows (~12 µs/row) | url metadata | training-harness timing, not serving |
| Message SVM inference | 25.07 ms / 1000 rows | message metadata | same caveat; tiny holdout |
| URL training | 4.43 s (182k rows) | url metadata | 2026-12-14 host, unknown specs |
| Message training | 0.18 s | message metadata | same |

These are development diagnostics, not SLOs.

## 2. Predicted hotspots (to measure)

| # | Hotspot | Why | Predicted impact | Fix direction |
|---|---|---|---|---|
| PERF-01 | Tranco 1M-row CSV parse at `ThreatIndex.load` | line-by-line Python split, full dict | cold start seconds + ~200–400 MB RAM (SGAP-05) | lazy-load / SQLite-indexed rank / top-100k trim option |
| PERF-02 | Full `threat_indicators` table scan into dicts | unbounded growth; ORM bypassed with raw SQL (good) but still full-load | RAM + start latency grow with feeds (SGAP-06) | indexed on-demand lookup; cache hot keys only |
| PERF-03 | KB JSON reload per process (`load_kb()` uncached) | 464 KB parse per detector init | minor ×N inits | `lru_cache` on `load_kb` |
| PERF-04 | Regex fan-out per message (594 imported + indicators + convergence) | linear in rules × text; `.{0,100}` windows | p99 on 50k-char adversarial (SGAP-01) | pre-filter by literal tokens; timing canary |
| PERF-05 | Embedded-URL ×20 full analysis | each runs threat+domain+brand+ML | worst-case 20× single-URL cost | parallelise (threads) or cap+sample hosts |
| PERF-06 | TF-IDF transform per scan (when models present) | vocab 20–40k | ~10–50 ms/scan predicted | acceptable; batch vectorise in batch mode |
| PERF-07 | Batch JSON accumulation | whole output in RAM + one print | OOM on large CSV (GAP-010) | JSONL streaming |
| PERF-08 | Streamlit shared engine + cold index | first UI scan pays full load | perceived hang | warm-up + progress indicator |

## 3. Missing performance practice (all CONFIRMED absent)

- No latency/memory/cold-start/concurrency tests (dims 308–310 🔴).
- No SLOs documented; no `benchmarks/` harness.
- No memory/disk monitoring (dims 291–293 🔴).

## 4. Recommended performance plan (stage 1, small)

1. Add `scripts/benchmark.py`: cold-start time, warm p50/p95 over 200-case fixture (rules-only + with-models), peak RSS (tracemalloc/resource), Tranco-load split-out.
2. CI perf smoke: assert warm p95 < 500 ms rules-only on ubuntu runner (generous; ratchet later).
3. Implement JSONL batch streaming (GAP-010) + re-benchmark 10k-row batch.
4. Cache `load_kb()`; measure before/after.
5. Decide Tranco strategy (full/lazy/trim) with memory numbers; document trade-off (popularity coverage vs RAM).
6. Concurrency test: 8-thread parallel scans, assert no errors + speedup recorded (GAP-037).

## 5. SLO proposal (to ratify after measurement)

- Warm single scan p95 < 150 ms rules-only, < 800 ms with all models.
- Cold start (import → first scan) < 10 s with full intel; < 3 s minimal.
- Batch ≥ 50 rows/s rules-only; streaming (constant memory).
- Peak RSS < 1.5 GB full / < 600 MB minimal.

---
*Analysis document; no benchmarks executed in this audit.*
