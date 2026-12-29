# Changelog

## 0.2.0 — Phase 2: trust, integrity & privacy foundations (2026-12-29)

Phase 2 exit gate: artifacts and knowledge are tamper-evident, PII handling
is hardened (en/hi/mr), and the database is migratable. Signatures are
additive (non-strict default); migrations are reversible to the Phase 1
baseline.

### Signing and release integrity (tasks 2.1–2.3)

- New `models/signing.py`: stdlib-only RFC 8032 Ed25519 (sign + verify),
  validated against a 1024-vector KAT corpus cross-checked with an audited
  library; standard raw key/signature formats interoperate with `cryptography`.
- Detached `.sig` sidecars for `models/saved/*.joblib`,
  `knowledge_base/kb_manifest.json` and `config/thresholds.json`; public keys
  in `trusted_keys/` (bootstrap key `dk-release-01`, seed destroyed after
  sealing — see `docs/KEY_CEREMONY.md`).
- `load_model(..., require_signature=...)` (+ `DK_REQUIRE_SIGNATURES=1`):
  bad signatures always refuse; missing sidecars refuse only in strict mode.
- Release manifests are schema v2 (`signer_id` + embedded `signatures`);
  rollback verifies every signature **before** snapshotting or staging.
  Schema v1 archives still restore in non-strict mode.
- New `scripts/sign_release.py` / `scripts/verify_release.py` (also as `main.py`
  `sign-release` / `verify-release`); CI gates the committed signatures
  strictly, and the train workflow signs fresh artifacts when `DK_SIGNING_KEY`
  is configured. `.gitattributes` pins sealed artifacts byte-identical
  (`-text`) so Windows CRLF checkouts cannot break verification.

### Versioned knowledge and outputs (tasks 2.4–2.5)

- `knowledge_base/KB_VERSION` (`1.0.0`) + hashed `kb_manifest.json`; rebuilds
  reseal via `scripts/build_knowledge_base.py`, releases re-sign.
- Thresholds live in signed `config/thresholds.json`; the aggregator uses the
  file only when its signature verifies, else compiled fail-safe defaults.
- `RiskResult` gains per-model `model_details` (name, version, score,
  calibrated, applicability, latency_ms), `kb_version` and
  `threat_snapshot_version`; every `Signal` carries an observation timestamp.
- `status` reports engine/KB/threshold/snapshot versions and per-model
  signature state.

### Privacy (tasks 2.6, 2.9)

- Redaction extended to phones, UPI, amounts, OTP/PIN/CVV, Aadhaar and PAN in
  English, Hindi, Marathi and code-mixed text; applied to batch previews and
  to indicator JSON before it reaches `prediction_logs`.
- `prune_prediction_logs.py` gains `--delete-id` (targeted erasure) and
  `--vacuum`; new `docs/PRIVACY.md` with the 90-day retention policy,
  cron/Task Scheduler schedules, erasure procedure and encrypted-volume
  guidance.

### Database (tasks 2.7–2.8)

- Alembic chain (`alembic.ini`, `0001` baseline == Phase 1 schema, `0002`
  adds `prediction_logs.kb_version` + `threat_snapshot_version`); every
  online migration takes a verified backup first and aborts when it fails.
  New dev dependency: `alembic 1.20.1` (+`Mako`).
- Database files, sidecars, backups and manifests are restricted to 0600 on
  POSIX; backups write a `.manifest.json` (SHA-256) that restores verify.

### Deliberate policy note

- A **present-but-bad** signature refuses in *every* mode (including
  default); only a *missing* sidecar warns-and-continues by default. This is
  stricter than "default warns" for tampered artifacts, and intentional.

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
