# Changelog

## Unreleased - utility/APK-delivery scam coverage

An MSEDCL-style message ("your electricity connection will be disconnected today...
download the updated billing application... bill.apk") graded `INSUFFICIENT_EVIDENCE`
(23.85): only `pressure_deadline` matched, so `IN-ELEC-001` (utility scam) could
never satisfy its `utility_context` + ``payment`` gate, and the APK link was only
a weak URL signal.

- Knowledge base + builder (`EXTRA_INDICATOR_PHRASES`): real phrasings added to
  `utility_context` ("electricity connection", "unpaid bill", "disconnection
  notice", MSEDCL/Mahadiscom/Mahavitaran, Indic variants), `payment_redirect`
  ("complete payment", "pay the bill", "clear the dues"), `remote_access`
  ("download the updated", "billing application", "app download", ".apk") and
  `verification_claim` ("unpaid bill", "bill due").
- Effect: the reported MSEDCL scam (English and Hindi) now grades `SCAM` (78.0)
  with `pattern_IN-ELEC-001` plus `embedded_downloadable_file_in_path`; ordinary
  bill notices stay `UNVERIFIED` (0.0) and Hinglish "aapka"/"apka" is not read
  as an `.apk` reference.
- Builder additions are a separate, idempotent `EXTRA_INDICATOR_PHRASES` map so a
  rebuild keeps them; the drift test now compares every indicator, not just two.
- 5 further regression tests (427 passed, 10 skipped).

## Unreleased - message-coverage fix (digital arrest / UPI collect)

Real scripts name an amount ("transfer 50,000") and use chat wording ("QR ko
scan karo"), which the fixed-phrase `payment_redirect` / `collect_request_qr`
indicators could never match. As a result the curated critical patterns
`IN-DA-001` (digital arrest) and `IN-UPI-001` (collect-request trap) never fired
for genuine wording: a textbook digital-arrest script came back
`INSUFFICIENT_EVIDENCE` (21.6) and a Hinglish refund/QR/PIN message
`SUSPICIOUS` (30.0).

- `features/text_features.py`: indicators may declare `regex` patterns in
  addition to `any_of` phrases; the clause-scoped negation guard now covers both
  (so "do not transfer 5000 to anyone" stays a warning, not evidence), and a
  malformed pattern is skipped instead of breaking detection.
- Knowledge base (`payment_redirect`, `collect_request_qr`) and its generator
  `scripts/build_knowledge_base.py` gain amount-bearing demand patterns
  (`transfer|send|pay|deposit` + amount, "transfer the money", Indic verbs) and
  the QR wording used in real chats ("qr ko scan", "qr scan karo", "scan the qr",
  "क्यूआर कोड स्कैन").
- Effect: digital-arrest scripts (English and Hindi) now grade `SCAM` (78.0) and
  Hinglish collect-request scams `SCAM` (86.1); genuine OTP notices still grade
  `SAFE_WITH_SUFFICIENT_EVIDENCE` and ordinary amounts stay `UNVERIFIED`.
- 17 regression tests in `tests/test_message_coverage_regressions.py`, including
  a builder/KB drift guard and a voice-transcript digital-arrest case.

## Unreleased — voice / call-recording scanning (TinyASR)

Optional, additive feature: forward a recorded scam call or voice note, the
recording is transcribed **on the device** and the existing explainable detector
grades the transcript. The network is used only by the explicit model-fetch
script; every text/URL/QR path is unchanged and works with TinyASR absent.

- New `detection/asr/` package: `audio.py` (decode → mono 16 kHz float32 with
  byte/duration caps), `model_registry.py` (per-code version resolution of
  `models.json`, HTTPS + host-allowlisted downloads, atomic gunzip, manifest with
  SHA-256), `tinyasr_binding.py` (ctypes over `tinyasr.h`/`tinylid.h`),
  `transcriber.py` (language policy, model-handle cache, never-raise results).
- New `detection/voice_detector.py`: transcript → existing message detector, with
  two honesty rules — no text means **no verdict**, and a machine transcript can
  never reach `SAFE_WITH_SUFFICIENT_EVIDENCE` (downgraded to `UNVERIFIED` with
  `asr_adjustment` evidence preserved).
- Streamlit UI gains a **🎙️ Voice / call recording** tab (language picker,
  local transcript with word timings, setup instructions when the library or
  packs are missing) and a voice block in **System status**.
- CLI gains `main.py voice --input ... --lang hi` (JSON report; exit 3 when no
  verdict is produced) and `python main.py status` now reports `voice_asr`.
- `scripts/fetch_tinyasr_models.py` fetches/unpacks packs (`--list`,
  `--languages`, `--india`, `--dry-run`, `--offline`).
- `DK_ASR_MODEL_CACHE` (default 2) caps how many ~120 MB packs stay in RAM, so
  memory-constrained hosts and phones can keep exactly one loaded.
- `docs/TINYASR_VOICE_SCAMS.md` documents the pipeline, install steps, Indian
  language coverage and upstream WER numbers, the measured MB/RAM footprint
  (code, per-pack download/disk/RAM, all-India totals) with four mobile
  deployment options, privacy/security properties and the validation gaps.
- 37 new tests in `tests/test_tinyasr_voice.py`; the full suite passes without
  the native library, the model packs or any network access.

## 0.1.0 — Phase 1: safety foundations (2026-12-29)

Phase 1 exit gate: deterministic rules-only behaviour, honest verdicts, bounded
I/O, reproducible installs, and a single audited CI pipeline. No model
retraining, no data acquisition, no production hardening (those are Phases 3+).

### Verdicts (tasks 1.2, 1.6)

- Seven-way verdict vocabulary everywhere: `SCAM`, `SUSPICIOUS`,
  `SAFE_WITH_SUFFICIENT_EVIDENCE`, `UNVERIFIED`, `INSUFFICIENT_EVIDENCE`,
  `INVALID_INPUT`, `ANALYSIS_FAILED`. Thresholds live only in
  `detection/evidence_aggregator.py` (`thresholds-v1-29.9-70.0`); every verdict
  carries a `verdict_basis` with the threshold version and reason.
- Absence of indicators is never presented as proof of safety: low-score input
  without benign context is `UNVERIFIED` (nothing either way) or
  `INSUFFICIENT_EVIDENCE` (sub-threshold indicators); empty/unparseable input is
  `INVALID_INPUT`; detector failures are `ANALYSIS_FAILED` (never low risk).
- Streamlit UI renders all seven verdicts, caps input at 50,000 chars, and
  supports an optional `DK_UI_TOKEN` access token (open by default for local
  single-user use).

### Supply chain and reproducibility (tasks 1.1, 1.13)

- Split requirements into `requirements.txt` (runtime, 9 direct + 40
  transitive), `requirements-ml.txt` (training stack) and
  `requirements-dev.txt` (tests/audit), every package pinned `==` with full
  release-file SHA-256 hashes generated from the PyPI JSON API. All installs
  and CI jobs use `--require-hashes`.
- Single canonical CI workflow (`.github/workflows/tests.yml`): tests on
  Ubuntu + Windows, `pip-audit` dependency scan, `gitleaks` secret scan, and a
  workflow self-check. Removed the duplicate `python-tests.yml`; training and
  benchmark workflows use the hashed lockfiles.
- `scripts/train_models.py` gains `--fail-on-gaps` (exit 3 unless every task
  promotes a model) and the training workflow exposes the `category` task.
- CI fixes: the secret-scan job passes `GITHUB_TOKEN` (now required by the
  gitleaks action), and the dev lock pins win32-only `colorama` (needed by
  pytest) so hashed Windows installs resolve. New maintainer check
  `scripts/check_lock_platform_coverage.py` (also run in CI) guards the
  Linux-freeze blind spot for platform-conditional pins.
- `pip-audit` is clean on the locked set: streamlit 1.69.0, requests 2.33.0,
  pillow 13.0.0 and pytest 9.0.3 replace pins with known CVEs. One finding
  (GHSA-rr9w-vmjp-9cg9, pillow ImageMath SIGFPE, no fixed release, not
  reachable from this project's pillow usage) is ignored in CI with a
  re-check note.

### Bounded I/O and integrity (tasks 1.3–1.5, 1.7–1.12, 1.14)

- `main.py batch`: `--max-rows` (default 10,000), `--max-bytes` (default 50 MB),
  `--output-jsonl` streaming, per-row error isolation with a summary, and PII
  redaction of input previews on by default (`--no-redact` to disable).
- New `datasets/zip_safety.py` guard (member count/size/total/ratio caps) used
  by all three archive extraction sites; new `datasets/redaction.py` for
  operator-visible previews.
- SQL staging writes are allowlisted and identifier-quoted in both
  `scripts/update_intelligence.py` and `database/repository.py`.
- Intelligence updates preserve operator tables (`update_history`,
  `prediction_logs`) across the atomic swap, append (never replace) history,
  and use tiered threat-row gates (soft minimum warns, hard floor rejects).
- `scripts/evaluate_models.py` loads models only through the SHA-256-checked
  path and scores end-to-end cases on accusation (SCAM/SUSPICIOUS) rather than
  the legacy SAFE label.
- Zero-width characters are stripped from one shared constant
  (`datasets/preprocessing.py`), also used by the imported-rule engine.
- `main.py status` reports `engine_version` (from `VERSION`), per-model runtime
  readiness and database errors without crashing; `status --strict` exits 3
  unless every expected model is runtime-ready.

### Tests

- New `tests/test_phase1_safety.py` (30 tests): exact verdict matrix, batch
  bounds/streaming/redaction, zip-bomb/count/size guards, SQL allowlists,
  history append/preservation, tampered-model rejection, workflow self-check,
  zero-width handling, UI token/cap, status strictness, redaction.
- Existing suites updated to the seven-way vocabulary: benign-input tests now
  assert non-accusation, exact-verdict tests pin the new mapping, and the two
  populated-database tests skip unless the database actually has tables
  (previously a table-less file broke the size-only guard).
