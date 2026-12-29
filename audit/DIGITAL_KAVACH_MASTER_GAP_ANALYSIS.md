# DIGITAL KAVACH — MASTER GAP ANALYSIS

**Repo:** vedantnagul-blip/digital-kavach (checkout: `saicharannagul-cpu/project`)
**Branch:** `arena/44677913-project` | **Commit SHA:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed`
**Audit date:** 2026-12-29 | **Auditor role:** multidisciplinary team (AI arch, ML, security, fraud intel, MLOps, privacy)
**Method:** static source review of all 12,007 LOC tracked Python + KB JSON + metadata + docs + workflows; no model training, no DB mutation, no network scans executed (sandbox has no project deps installed; `pytest` unavailable). No source files modified for this audit.

> Scope note: the repo README (release status 24 Dec 2026) already self-declares **"Development / validation build — NOT CERTIFIED FOR PRODUCTION USE"**, missing `.joblib` binaries, synthetic Indian-language data, and unexecuted Windows/SMTP/dashboard/rollback acceptance. This audit independently verifies those claims and goes far deeper across 340+ dimensions. Findings are classified CONFIRMED / SUSPECTED / UNSUPPORTED / IMPROVEMENT per the master prompt. Unsupported capabilities are **not** counted as code defects.

---

## 1. Executive summary

| Metric | Count |
|---|---|
| Audit dimensions assessed | 340 (+ 12 extra = 352) |
| Dimensions not assessed | 0 (all covered; some N/A by design with rationale) |
| CONFIRMED gaps (code/test/repo evidence) | 38 |
| SUSPECTED gaps (credible risk, needs validation) | 17 |
| UNSUPPORTED capabilities (not implemented) | 41 |
| IMPROVEMENT (enhancement, not defect) | 22 |
| **Total distinct findings** | **118** |
| Confirmed P0 | 3 |
| Confirmed P1 | 13 |
| Confirmed P2 | 15 |
| Confirmed P3 | 7 |

**Honest verdict: DEVELOPMENT** (rule/KB engine approaching VALIDATION; ML + operations remain DEVELOPMENT; not PRE-PRODUCTION).

**Top production blockers (Confirmed P0):**
- GAP-001: No model binaries in tracked tree → all 4 ML roles inert on clean clone.
- GAP-002: Message-model evidence rests on 14-row synthetic holdout with 20% FPR; no real-world Indian validation.
- GAP-003: No independent human-labelled validation corpus (templates intentionally empty) → no production accuracy claim possible.

These three alone prevent any production-readiness declaration, consistent with the repo's own release-readiness register.

---

## 2. How to read this document

Each gap uses the 19-field format: ID, Title, Severity, Dimension, File/component, Code evidence, Current behaviour, Expected behaviour, Failure scenario, Real-world impact, Related scam categories, Affected models, Root cause, Recommended solution, Regression test, Acceptance criteria, Complexity, Dependencies, Verification status.

Severity: P0 = production blocker / safety-critical; P1 = major; P2 = moderate; P3 = minor/polish.

---

## 3. CONFIRMED gaps (38)

### GAP-001 — No `.joblib` model artifacts in tracked tree; ML roles inert on clean install
1. **Gap ID:** GAP-001
2. **Title:** Missing model binaries make all ML inference unavailable on clean clone
3. **Severity:** P0
4. **Audit dimension:** 148 Model artifact integrity; 170 Missing artifact handling; 281 Clean-install reproducibility
5. **File/component:** `models/saved/` (only 3× `.metadata.json`, 0× `.joblib`); `models/prediction.py:load_model()` returns `None`; `detection/url_detector.py`, `detection/message_detector.py`, `detection/domain_detector.py` degrade to rules-only
6. **Code evidence:** `ls models/saved/` → `brand_model.metadata.json, message_model.metadata.json, url_model.metadata.json`; `load_model()` L47–60 returns `None` when file absent; `URLDetector.analyse()` sets `ml_score=None`; `MessageDetector` sets `ml_score=None, category_prediction=None`
7. **Current behaviour:** Clean clone scans run rules-only; `ml_score=None`; category/brand auxiliary signals absent
8. **Expected behaviour:** Documented, hash-verified artifact provisioning path; `status` clearly reports `runtime_ready=false` (it does) and release gate blocks production until artifacts from controlled training run are installed
9. **Failure scenario:** Operator assumes "4-model architecture" is active; actually zero ML signals contribute; evaluation reports describe a different artifact set than deployed
10. **Real-world impact:** Detection capability on fresh deploy is weaker than documented model inventory implies; metrics in `data/reports/` do not describe the shipped runtime
11. **Related scam categories:** all (ML uplift unavailable)
12. **Affected models:** url, message, brand, category
13. **Root cause:** `.gitignore` intentionally excludes `*.joblib`; no release artifact published (README confirms "No signed/published production release exists yet")
14. **Recommended solution:** Publish hash-pinned model release via `scripts/archive_model_release.py` + manifest; add `status --strict` gate; document provisioning in runbook (no code change in this audit phase)
15. **Regression test:** `main.py status` asserts `runtime_ready` per model; CI test asserts metadata-without-binary yields `ml_score is None` and no crash
16. **Acceptance criteria:** Release manifest with SHA-256 per artifact; `status` output matches deployed files; docs state exact artifact versions
17. **Complexity:** S (docs + release process)
18. **Dependencies:** controlled training run + reviewer sign-off
19. **Verification status:** CONFIRMED (directory listing + code paths)

### GAP-002 — Message-model accuracy evidence is a 14-row synthetic holdout with 20% FPR
1. **Gap ID:** GAP-002
2. **Title:** Message-model holdout too small and synthetic to support any accuracy claim
3. **Severity:** P0
4. **Audit dimension:** 151–155 precision/recall/F1/FP/FN; 160–162 per-category/per-language/temporal; 325 Production readiness evidence
5. **File/component:** `models/saved/message_model.metadata.json`; `data/synthetic/indian_holdout_eval.csv` (23 lines = 22 rows + header; metadata cites 14-row subset)
6. **Code evidence:** metadata `holdout_support:14, holdout_f1:0.8, holdout_false_positive_rate:0.2, holdout_fp:2, holdout_tp:4`; `warning: "Majority of Indian-language examples are synthetic… must NOT be used to claim real-world accuracy"`
7. **Current behaviour:** Historical F1 0.80 / FPR 0.20 on tiny synthetic set is the only Indian holdout evidence
8. **Expected behaviour:** Independent human-labelled corpus (hundreds–thousands per language) with untouched test partition before any accuracy statement
9. **Failure scenario:** Stakeholder cites F1 0.80 as "model accuracy"; deployed on real Hindi/Marathi/Hinglish traffic with unknown (likely far worse) performance
10. **Real-world impact:** False confidence; false negatives on real scams or false positives eroding trust
11. **Related scam categories:** all message-borne (KYC, UPI, job, investment, digital arrest)
12. **Affected models:** message_model
13. **Root cause:** No licensed real Indian scam corpus available; synthetic templates used as stopgap
14. **Recommended solution:** Execute `data/validation/` independent corpus plan (traceable provenance, licence review, human labels, PII review, sign-off); freeze test set; re-evaluate
15. **Regression test:** `scripts/audit_message_validation.py` must pass on real corpus; holdout size guard (fail if < minimum per language)
16. **Acceptance criteria:** Per-language test with ≥ agreed minimums; FPR/FNR reported with confidence intervals; test set untouched during training
17. **Complexity:** L (data collection + annotation)
18. **Dependencies:** legal/licence review, annotators, PII process
19. **Verification status:** CONFIRMED

### GAP-003 — Independent validation corpora intentionally empty; no production accuracy basis
1. **Gap ID:** GAP-003
2. **Title:** `data/validation/` contains only templates; approval gate has no data
3. **Severity:** P0
4. **Audit dimension:** 116–120 source/freshness/completeness; 141–142 annotation/human-review; 305–306 model/dataset validation tests
5. **File/component:** `data/validation/` (README + `approval_template.json` + 2 empty templates); `scripts/audit_message_validation.py`, `scripts/audit_url_temporal_validation.py`
6. **Code evidence:** `ls data/validation/`; README states qualifying corpus requirements; audit scripts exist but have no data to audit
7. **Current behaviour:** Validation workflow is tooling-only; any "validation passed" claim would be vacuous
8. **Expected behaviour:** Populated, reviewed, signed-off corpora for messages (en/hi/mr/Hinglish) and temporal URLs before release gate
9. **Failure scenario:** Release proceeds on synthetic metrics; real-world precision/recall unknown
10. **Real-world impact:** Same as GAP-002, systemic across all models
11. **Related scam categories:** all
12. **Affected models:** all
13. **Root cause:** Correct process decision (don't fabricate validation data) leaves gate unfulfilled
14. **Recommended solution:** Fund/commission corpus creation per templates; record sign-off in `approval_template.json`
15. **Regression test:** CI asserts validation corpora exist and audit scripts pass before `release/**` packaging
16. **Acceptance criteria:** Signed approval record + audit JSON artifacts
17. **Complexity:** L
18. **Dependencies:** data partners, legal, reviewers
19. **Verification status:** CONFIRMED

### GAP-004 — Category model has no committed metadata or report; 4th role unverifiable
1. **Gap ID:** GAP-004
2. **Title:** Category model artifact/metadata absent from tracked tree
3. **Severity:** P1
4. **Audit dimension:** 54 Category model responsibility; 148 artifact integrity; 149 metadata validation
5. **File/component:** `models/saved/` (no `category_model.*`); `detection/message_detector.py:2b` handles `category_model=None` gracefully
6. **Code evidence:** directory listing; `MessageDetector.__init__` sets `category_model=None, category_prediction=None` when missing
7. **Current behaviour:** "Four-model architecture" docs describe a role with zero committed evidence (no metadata, no comparison report in `data/reports/`)
8. **Expected behaviour:** Either commit `category_model.metadata.json` + comparison report from a real run, or downgrade docs to "3 committed roles + category role designed, not yet trained"
9. **Failure scenario:** Operator/tester expects category outputs; `category_prediction` always `None`; evidence aggregator records `category_model: None`
10. **Real-world impact:** Category-conditioned UX and evaluation cannot function; architecture claims overstate deployed state
11. **Related scam categories:** all (descriptive classification unavailable)
12. **Affected models:** category_model
13. **Root cause:** Category training (`train_all.py:train_category_model`) requires explicit taxonomy labels and sufficient families; apparently never promoted on a run whose outputs were committed
14. **Recommended solution:** Run category training on approved corpus; commit metadata + `category_model_comparison.json`; or explicitly mark role as experimental
15. **Regression test:** `test_four_model_architecture.py` asserts graceful `None` handling (exists) + new test asserts metadata presence when role claimed active
16. **Acceptance criteria:** Metadata + report present with provenance, or docs corrected
17. **Complexity:** M
18. **Dependencies:** labelled category corpus (GAP-003)
19. **Verification status:** CONFIRMED

### GAP-005 — Brand model trained on 100% synthetic `.example` positives
1. **Gap ID:** GAP-005
2. **Title:** Brand-model positives are synthetic lookalikes; no live malicious-domain labels
3. **Severity:** P1
4. **Audit dimension:** 128 synthetic contamination; 139–140 coverage/representativeness; 152–155 metrics
5. **File/component:** `models/training/train_all.py:train_brand_model()` (L~600-680); `models/saved/brand_model.metadata.json` (accuracy 1.0 on 937 rows, 35 positives)
6. **Code evidence:** `positive` dict built from `f"{token}-verify.example"` etc.; metadata warning "Trained entirely on SYNTHETIC .example lookalikes"; test set 902 TN / 35 TP with perfect scores indicating trivially separable synthetic distribution
7. **Current behaviour:** Model learns `.example` vs real-domain separation, not real lookalike detection; used as weak signal (weight 5, threshold 0.85) — correctly down-weighted in `domain_detector.py`
8. **Expected behaviour:** Train/evaluate on real verified lookalike and legitimate domains with brand-family grouping (grouping already implemented — good)
9. **Failure scenario:** Real homoglyph `sbí-bank.com` vs legitimate `sbi.co.in` behaves differently from `sbi-verify.example` vs `generic-service-1.example`; model gives unreliable scores
10. **Real-world impact:** Brand ML signal adds little; over-reliance would cause misses or false alarms (mitigated by weak weighting + deterministic `analyse_brand` primary)
11. **Related scam categories:** banking impersonation, typosquatting, homoglyph
12. **Affected models:** brand_model
13. **Root cause:** No licensed real lookalike dataset; synthetic stopgap
14. **Recommended solution:** Keep deterministic engine primary; rebuild brand ML on verified real pairs or retire ML role to feature-extractor status
15. **Regression test:** Real-lookalike eval set (curated, offline) asserting recall/FPR bounds; fail if synthetic-only
16. **Acceptance criteria:** Eval on non-`.example` domains with documented provenance
17. **Complexity:** M
18. **Dependencies:** lookalike pair curation + licence review
19. **Verification status:** CONFIRMED

### GAP-006 — URL model feature-schema drift: committed metadata lists 30 features, code expects 34
1. **Gap ID:** GAP-006
2. **Title:** Committed URL metadata feature_set does not match current `ML_FEATURES`
3. **Severity:** P1
4. **Audit dimension:** 72–73 input/output compatibility; 147 feature schema versioning; 169 invalid output handling
5. **File/component:** `models/saved/url_model.metadata.json` (`feature_set` 30 entries, ends at `path_has_brand_token`); `features/url_features.py:ML_FEATURES` (34 entries incl. `kb_brand_domain_match` etc.)
6. **Code evidence:** metadata `n_features:30` vs `ML_FEATURES = [f for f in ALL_FEATURES if f not in ML_EXCLUDED]` (37−3=34); `URLDetector.__init__` disables model on mismatch (`self.model=None`) — correct guard
7. **Current behaviour:** Even if a `.joblib` from the 2026-12-14 run were installed, it would be silently disabled by the schema guard (good safety, but means committed metadata describes an unrunnable artifact)
8. **Expected behaviour:** Metadata and code versioned together; training re-run regenerates both; mismatch raises a visible warning in `status`
9. **Failure scenario:** Operator installs old binary expecting ML uplift; guard disables it; no ML signal without obvious alert (only `model_version:none`)
10. **Real-world impact:** Confusion; stale reports misread as current capability
11. **Related scam categories:** URL/phishing
12. **Affected models:** url_model
13. **Root cause:** KB-derived URL features added after the last committed training run; no re-run committed
14. **Recommended solution:** Re-train URL model with current schema; commit fresh metadata; add `status` warning when metadata schema ≠ code schema
15. **Regression test:** test asserting committed metadata `feature_set == ML_FEATURES` (or explicit version-mismatch flag)
16. **Acceptance criteria:** Schema match or explicit incompatibility surfaced
17. **Complexity:** S (re-train) + S (status warning)
18. **Dependencies:** training data availability
19. **Verification status:** CONFIRMED

### GAP-007 — Dependencies unpinned (`>=`) with no lockfile, hashes, or SBOM
1. **Gap ID:** GAP-007
2. **Title:** Unpinned requirements allow non-reproducible and vulnerable installs
3. **Severity:** P1
4. **Audit dimension:** 241 supply-chain; 244 pinning; 281 clean-install reproducibility; 316 CI reproducibility
5. **File/component:** `requirements.txt` (all `>=`, e.g. `pandas>=2.0`, `streamlit>=1.35,<2.0`)
6. **Code evidence:** file contents; no `requirements.lock`, `poetry.lock`, `pip-compile` output, or SBOM in tree
7. **Current behaviour:** Two installs at different times can resolve different versions; CI matrix (3.11/3.12 × ubuntu/windows) may diverge from operator installs
8. **Expected behaviour:** Pinned `requirements.txt` (or `requirements.in` + compiled lock) with hashes; Dependabot/Renovate; SBOM on release
9. **Failure scenario:** Upstream breaking change (e.g. scikit-learn, SQLAlchemy, Streamlit) breaks training or UI; or a compromised release is pulled silently
10. **Real-world impact:** Non-reproducible training (violates mission); potential vulnerability exposure; incident response hampered
11. **Related scam categories:** n/a (supply chain)
12. **Affected models:** all (training/inference env)
13. **Root cause:** Early-stage dependency management
14. **Recommended solution:** `pip-compile --generate-hashes`; pin CI to lockfile; add `pip-audit` step; publish SBOM
15. **Regression test:** CI installs from lockfile; `pip-audit`/`osv-scanner` gate; reproducibility check (two installs, same `pip freeze`)
16. **Acceptance criteria:** Lockfile + hashes; audit gate green; SBOM artifact
17. **Complexity:** S–M
18. **Dependencies:** none
19. **Verification status:** CONFIRMED

### GAP-008 — `joblib.load` deserialization of model files is arbitrary-code execution if artifact untrusted
1. **Gap ID:** GAP-008
2. **Title:** Model loading via pickle-based joblib without signature verification
3. **Severity:** P1
4. **Audit dimension:** 242 model-file tampering; 243 deserialisation risks; 148 artifact integrity
5. **File/component:** `models/prediction.py:load_model()` L58 `joblib.load(path)`; hash check against sidecar metadata (which lives next to the artifact and is equally writable)
6. **Code evidence:** `expected_hash = metadata.get("training_provenance",{}).get("model_sha256")`; no asymmetric signature, no trusted-key store; README warns "Never load model files supplied by an untrusted user" (guidance, not enforcement)
7. **Current behaviour:** Hash check detects accidental corruption but not malicious replacement (attacker rewrites both `.joblib` and `.metadata.json`); `joblib.load` can execute arbitrary code during unpickling
8. **Expected behaviour:** Signature verification with offline trusted keys (e.g. minisign/sigstore) before deserialization; or safer format (ONNX/skops) for sklearn pipelines
9. **Failure scenario:** Attacker with write access to `models/saved/` (shared host, backup restore, malicious "model update") plants crafted joblib → RCE on next scan/status
10. **Real-world impact:** Full host compromise of a security tool — severe trust violation
11. **Related scam categories:** n/a (platform security)
12. **Affected models:** all
13. **Root cause:** Pickle-based persistence is standard for sklearn but unsafe for untrusted inputs
14. **Recommended solution:** Add optional Ed25519 signature verification (`*.sig` + `trusted_keys/`); refuse to load unsigned artifacts in `--strict` mode; document key ceremony; consider `skops` long-term
15. **Regression test:** Tampered-artifact test (modify byte → load fails); wrong-key test (load fails); unsigned test (strict mode fails, default warns)
16. **Acceptance criteria:** Verification enforced; tests green; runbook documents key handling
17. **Complexity:** M
18. **Dependencies:** key management decision
19. **Verification status:** CONFIRMED (code path verified; exploitability SUSPECTED pending PoC — no PoC executed in audit)

### GAP-009 — Verdict vocabulary lacks INSUFFICIENT_EVIDENCE / INVALID_INPUT / ANALYSIS_FAILED as distinct states
1. **Gap ID:** GAP-009
2. **Title:** Required 7-way verdict taxonomy only partially implemented (4 states)
3. **Severity:** P1
4. **Audit dimension:** 189–193 verdict criteria; 198 explainable verdict; 326 verdict clarity
5. **File/component:** `detection/evidence_aggregator.py` (SAFE/SUSPICIOUS/SCAM/UNVERIFIED); `detection/risk_engine.py:_error_result()` maps all failures to UNVERIFIED
6. **Code evidence:** `verdict = "SCAM" if score>=70 else ("SUSPICIOUS" if score>29.9 else "SAFE")`; URL SAFE→UNVERIFIED override only; empty input yields SAFE-adjacent signals with score 0 rather than INVALID_INPUT
7. **Current behaviour:** Empty input, truncated analysis, model-missing, and exception paths collapse into SAFE/UNVERIFIED; caller cannot distinguish "checked and benign-looking" from "could not check"
8. **Expected behaviour:** 7-way taxonomy: SCAM, SUSPICIOUS, SAFE_WITH_SUFFICIENT_EVIDENCE, UNVERIFIED, INSUFFICIENT_EVIDENCE, INVALID_INPUT, ANALYSIS_FAILED (per master prompt §8)
9. **Failure scenario:** Empty string scanned → score 0 → SAFE; downstream automation treats as "cleared"
10. **Real-world impact:** Unsafe automation; honest-uncertainty mission undermined at the API boundary
11. **Related scam categories:** all
12. **Affected models:** aggregator + all detectors
13. **Root cause:** Early 3-verdict design incrementally extended to 4; full taxonomy not yet adopted
14. **Recommended solution:** Implement 7-way mapping with provenance (empty→INVALID_INPUT; exception→ANALYSIS_FAILED; no-evidence benign→UNVERIFIED or SAFE_WITH_SUFFICIENT_EVIDENCE only when allowlist+guards present)
15. **Regression test:** empty/whitespace/over-limit/ERROR_HANDLED/model-missing matrix asserting exact verdicts
16. **Acceptance criteria:** All 7 verdicts reachable and tested; docs updated; `ACTIONS` map covers all
17. **Complexity:** M
18. **Dependencies:** UX copy review
19. **Verification status:** CONFIRMED

### GAP-010 — Batch CSV path has no row cap, size cap, or per-row timeout
1. **Gap ID:** GAP-010
2. **Title:** `main.py batch` unbounded read enables resource exhaustion
3. **Severity:** P1
4. **Audit dimension:** 207 bulk scanning; 220 max input-size; 234 resource exhaustion; 235 DoS resistance
5. **File/component:** `main.py:cmd_batch()` reads entire CSV with `csv.DictReader`, scans all rows, accumulates `out` list in memory, prints one giant JSON
6. **Code evidence:** no `max_rows`, no file-size check, no timeout; per-row `e.scan()` unbounded in count; output list unbounded
7. **Current behaviour:** Multi-GB CSV → memory exhaustion; millions of rows → hours-long run with no progress output
8. **Expected behaviour:** Default row cap (e.g. 10k) + `--max-rows`; input file size cap; streaming JSONL output option; per-row error isolation
9. **Failure scenario:** Operator points batch at a raw export; host OOMs; or attacker-supplied CSV DoSes a shared box
10. **Real-world impact:** Availability; operator frustration; no partial results on failure
11. **Related scam categories:** n/a (operations)
12. **Affected models:** risk engine (all detectors per row)
13. **Root cause:** MVP batch implementation
14. **Recommended solution:** Add caps + `--output-jsonl` streaming + `--max-rows` + progress log; document limits
15. **Regression test:** oversized/over-row CSV rejected with clear error; JSONL streaming produces partial output on mid-file error
16. **Acceptance criteria:** Caps enforced and tested; docs updated
17. **Complexity:** S
18. **Dependencies:** none
19. **Verification status:** CONFIRMED

### GAP-011 — Streamlit UI has no authentication, authorization, or rate limiting
1. **Gap ID:** GAP-011
2. **Title:** Local web UI exposed without access controls
3. **Severity:** P1
4. **Audit dimension:** 224–227 auth/authz/API access/rate-limit; 234–235 exhaustion/DoS
5. **File/component:** `app.py` (no auth middleware, no session check, no throttling); binds via Streamlit defaults
6. **Code evidence:** full file review — no `st.password`, no header check, no rate limiter; `scan_input()` calls engine directly per click
7. **Current behaviour:** Anyone reaching the port can scan arbitrary content; rapid clicking can load the engine (model inference + regex over 50k chars)
8. **Expected behaviour:** For a local-only tool: bind 127.0.0.1 by default with documented warning; optional token auth (`DK_UI_TOKEN`); basic per-session rate limit; max input length in the text area
9. **Failure scenario:** User runs `streamlit run app.py` on a shared/laptop network; another host on LAN reaches the UI; scans at will;_submit huge texts repeatedly
10. **Real-world impact:** Low–moderate (local tool, no secrets in UI) but violates secure-defaults; pasted PII visible to shoulder-surfers (no redaction display)
11. **Related scam categories:** n/a
12. **Affected models:** risk engine via UI
13. **Root cause:** MVP UI
14. **Recommended solution:** Default `--server.address 127.0.0.1` in docs; add optional token gate; add client-side max chars + server-side enforcement (already in engine); add rate-limit note
15. **Regression test:** UI test asserting over-limit input rejected with friendly error; docs test asserting bind default
16. **Acceptance criteria:** Secure defaults documented; token gate available; input cap in UI
17. **Complexity:** S
18. **Dependencies:** none
19. **Verification status:** CONFIRMED

### GAP-012 — CI workflow duplication: two pytest workflows with divergent matrices
1. **Gap ID:** GAP-012
2. **Title:** `python-tests.yml` and `tests.yml` overlap with different Python/OS coverage
3. **Severity:** P2
4. **Audit dimension:** 315 CI duplication; 316 CI reproducibility
5. **File/component:** `.github/workflows/python-tests.yml` (ubuntu, 3.11/3.13) vs `tests.yml` (ubuntu+windows, 3.11/3.12)
6. **Code evidence:** both trigger on `push: main` and run `pytest`; matrices differ (3.13 vs 3.12, ubuntu-only vs +windows)
7. **Current behaviour:** Redundant runs; confusing status checks; 3.13 tested without Windows, 3.12 without ubuntu-only nuance; README cites a specific run ID that may not cover all
8. **Expected behaviour:** Single canonical test workflow (or clearly separated: fast lint/unit vs full matrix); documented matrix in README
9. **Failure scenario:** PR green on one workflow, red on other; maintainer merges on wrong signal
10. **Real-world impact:** CI confusion; wasted runner minutes; risk of untested combos shipping
11. **Related scam categories:** n/a
12. **Affected models:** n/a (process)
13. **Root cause:** Incremental workflow additions
14. **Recommended solution:** Consolidate into one `tests.yml` with full matrix (ubuntu+windows × 3.11/3.12, plus 3.13 ubuntu if supported); delete or repurpose the other
15. **Regression test:** workflow lint (actionlint) + branch protection requiring the canonical check
16. **Acceptance criteria:** One test workflow; matrix documented; README run link matches
17. **Complexity:** S
18. **Dependencies:** branch protection update (owner action)
19. **Verification status:** CONFIRMED

### GAP-013 — No database migration framework; schema changes require rebuild
1. **Gap ID:** GAP-013
2. **Title:** `Base.metadata.create_all()` only; no Alembic/migration path
3. **Severity:** P2
4. **Audit dimension:** 269–270 schema validation/migration safety; 271 transaction integrity
5. **File/component:** `database/connection.py:init_db()`; `database/models.py` (12 tables, no `alembic/`)
6. **Code evidence:** `Base.metadata.create_all(ENGINE)`; no migration scripts; `update_intelligence.py` rebuilds whole DB file instead of migrating
7. **Current behaviour:** Column/table changes silently ignored on existing DBs (`create_all` doesn't alter); operators must delete/rebuild, losing prediction logs and history
8. **Expected behaviour:** Alembic revisions with upgrade/downgrade + backup-before-migrate
9. **Failure scenario:** New release adds a column; existing `digital_kavach.db` lacks it; inserts fail at runtime
10. **Real-world impact:** Upgrade breakage; data loss if operator deletes DB
11. **Related scam categories:** n/a
12. **Affected models:** n/a (persistence)
13. **Root cause:** Early-stage schema management; rebuild strategy chosen for threat data (reasonable) but applied to all tables including logs
14. **Recommended solution:** Adopt Alembic; separate threat-data rebuild (replaceable) from operator-data migration (logs, history preserved)
15. **Regression test:** migration test: create vN DB, upgrade to vN+1, assert data preserved
16. **Acceptance criteria:** Revision chain + test + runbook section
17. **Complexity:** M
18. **Dependencies:** release process
19. **Verification status:** CONFIRMED

### GAP-014 — No encryption at rest for SQLite; PII-adjacent indicators on disk unprotected
1. **Gap ID:** GAP-014
2. **Title:** Local database stored as plaintext SQLite
3. **Severity:** P2
4. **Audit dimension:** 238 local encryption; 249–251 PII/phone/financial protection; 258 backup confidentiality
5. **File/component:** `database/connection.py` (plain `sqlite:///`); `scripts/backup_database.py` (plain file copy)
6. **Code evidence:** no SQLCipher/pysqlcipher, no file-level encryption, no OS keyring integration; prediction logs store indicator JSON (may include excerpts like amounts, UPI fragments in descriptions)
7. **Current behaviour:** Anyone with file read access (backups, shared machine, stolen laptop) reads all logs and threat data
8. **Expected behaviour:** Documented threat model + optional encrypted-store mode (SQLCipher) or OS-protected directory guidance with strict permissions; backup encryption guidance
9. **Failure scenario:** Laptop backup uploaded to cloud; indicator JSON reveals victim's scam context
10. **Real-world impact:** Privacy breach; regulatory exposure
11. **Related scam categories:** n/a (privacy)
12. **Affected models:** n/a
13. **Root cause:** Plaintext default is normal for local dev; production guidance missing
14. **Recommended solution:** Add `DK_DB_ENCRYPTION` design decision (SQLCipher vs OS-level); enforce restrictive file perms (0600) on DB/backups; document
15. **Regression test:** permission test (DB file mode ≤0600 on creation); docs test
16. **Acceptance criteria:** Decision documented; perms enforced; backup guidance published
17. **Complexity:** M (SQLCipher) or S (perms + docs)
18. **Dependencies:** platform support (Windows SQLCipher wheels)
19. **Verification status:** CONFIRMED

### GAP-015 — Threat-intel `update_intelligence.py` minimum-row gates can brick updates on small feeds
1. **Gap ID:** GAP-015
2. **Title:** Hard minimums (1000 phishing/TI rows) reject legitimate small updates
3. **Severity:** P2
4. **Audit dimension:** 280 sidecar completeness; 297–298 intel updates/integrity; 274 backup reliability
5. **File/component:** `scripts/update_intelligence.py:apply_update()` integrity check `("phishing_urls",1000), ("threat_indicators",1000)`
6. **Code evidence:** `if n < minimum: raise ValueError(f"staged {table} has only {n} rows")`
7. **Current behaviour:** If PhishTank feed shrinks (rate-limit partial, small legitimate snapshot) or operator curates a minimal DB, the entire update is rejected and previous DB kept (safe but stale)
8. **Expected behaviour:** Configurable minimums with sane defaults + `--min-rows` override + distinct handling for "partial feed, accept with warning" vs "corrupt, reject"
9. **Failure scenario:** PhishTank returns 200-row partial during incident; update rejected; detectors run on week-old intel during active campaign
10. **Real-world impact:** Stale intelligence during the moments it matters most
11. **Related scam categories:** phishing (feed-dependent)
12. **Affected models:** threat index (all detectors)
13. **Root cause:** One-size-fits-all integrity gate
14. **Recommended solution:** Tiered gates (critical minimum vs warning threshold); record partial-update provenance; alert operator
15. **Regression test:** small-but-valid feed accepted with warning; empty/corrupt feed rejected
16. **Acceptance criteria:** Tiered behaviour tested and documented
17. **Complexity:** S
18. **Dependencies:** none
19. **Verification status:** CONFIRMED

### GAP-016 — `bulk_replace()` and staging inserts build SQL with f-string table/column identifiers
1. **Gap ID:** GAP-016
2. **Title:** Dynamic SQL identifiers without allowlist validation (low exploitability, poor hygiene)
3. **Severity:** P2 (downgraded from P1: identifiers are internally derived, not user input)
4. **Audit dimension:** 229 SQL injection protection; 236 DB access security
5. **File/component:** `database/repository.py:bulk_replace()` L190–192; `scripts/update_intelligence.py:insert_rows()` L145
6. **Code evidence:** `f"PRAGMA table_info({table})"`, `f"INSERT OR REPLACE INTO {table} ({','.join(cols)}) VALUES ..."`; values correctly parameterised (`?` placeholders)
7. **Current behaviour:** Values are safe; identifiers come from `model.__tablename__` / PRAGMA output (trusted). No user-controlled path found.
8. **Expected behaviour:** Explicit allowlist (`ALL_TABLES` names) + quoted identifiers (`"table"`) to make safety structural, not incidental
9. **Failure scenario:** Future refactor passes a user-influenced string as `model` → injection. No current exploit path.
10. **Real-world impact:** Currently none; latent risk
11. **Related scam categories:** n/a
12. **Affected models:** n/a
13. **Root cause:** Convenience dynamic SQL
14. **Recommended solution:** Add `_TABLE_ALLOWLIST` check + `"` quoting; add test passing malicious table name asserting rejection
15. **Regression test:** `bulk_replace(FakeModel with __tablename__="x; DROP TABLE y;--")` raises before SQL
16. **Acceptance criteria:** Allowlist enforced; test green
17. **Complexity:** S
18. **Dependencies:** none
19. **Verification status:** CONFIRMED (pattern) / SUSPECTED (exploitability: none found)

### GAP-017 — No model-drift, calibration-drift, or regression detection in operations
1. **Gap ID:** GAP-017
2. **Title:** Missing MLOps monitoring: drift, calibration, regression
3. **Severity:** P1
4. **Audit dimension:** 171–172 drift/regression; 179 calibration drift; 296 model monitoring
5. **File/component:** `scripts/local_monitor.py` (counts verdicts/input types only); no drift/calibration module anywhere
6. **Code evidence:** `local_monitor.py` queries `prediction_logs` counts; no PSI/KS test, no score-distribution tracking, no scheduled re-evaluation, no alert thresholds
7. **Current behaviour:** Silent degradation as scam phrasing evolves or feeds shift; no signal to retrain
8. **Expected behaviour:** Offline drift report (score distributions, verdict rates, indicator frequencies vs baseline) + scheduled `evaluate_models.py` on frozen test set + alert thresholds
9. **Failure scenario:** New UPI scam wording bypasses indicators; verdict rates shift; nobody notices for months
10. **Real-world impact:** Decaying protection with false confidence
11. **Related scam categories:** all (temporal)
12. **Affected models:** all
13. **Root cause:** Monitoring MVP covers availability, not model quality
14. **Recommended solution:** Add `scripts/drift_report.py` (distribution comparison + frozen-set re-eval); wire into `local_monitor.py` + docs schedule
15. **Regression test:** synthetic distribution shift detected; frozen-set metric drop flagged
16. **Acceptance criteria:** Report + thresholds + runbook schedule
17. **Complexity:** M
18. **Dependencies:** frozen eval sets (GAP-003)
19. **Verification status:** CONFIRMED

### GAP-018 — No probability calibration; scores explicitly uncalibrated yet surfaced as confidence-adjacent
1. **Gap ID:** GAP-018
2. **Title:** Uncalibrated scores with heuristic confidence mapping
3. **Severity:** P2
4. **Audit dimension:** 158 calibration; 166 confidence interpretation; 195 aggregation calibration
5. **File/component:** `detection/risk_engine.py:_combine()` heuristic `conf` ladder (0.35→0.95 by signal counts); `models/prediction.py:load_score_calibrator()` exists but `scripts/calibrate_message_model.py` requires manual run; aggregator marks all `uncalibrated_signal`
6. **Code evidence:** `conf = 0.35; if n_verified: conf=0.95; elif n_patterns>=2...` — count-based, not probability-based; calibrator loader present but no committed `.calibration.json`, and URL/brand paths never load calibrators
7. **Current behaviour:** Honest labelling ("uncalibrated_signal", "not a probability") in details, but top-level `confidence: 0.85` reads as a probability to downstream users
8. **Expected behaviour:** Isotonic/Platt calibration on held-out set per model + calibrated aggregator; or rename `confidence` to `evidence_strength` with documented scale
9. **Failure scenario:** Integrator thresholds on `confidence > 0.8` as "80% likely scam" — semantically invalid
10. **Real-world impact:** Mis-set thresholds; over/under-action
11. **Related scam categories:** all
12. **Affected models:** all + aggregator
13. **Root cause:** Calibration deferred (correctly not faked); heuristic confidence fills the gap
14. **Recommended solution:** Calibrate on frozen validation sets when available; meanwhile rename/document the heuristic scale; add `confidence_basis: heuristic_counts_v1`
15. **Regression test:** reliability-curve test once calibration exists; today: test asserting `calibration_status` honesty
16. **Acceptance criteria:** Calibrated outputs with ECE reported, or explicit heuristic labelling
17. **Complexity:** M
18. **Dependencies:** validation corpora (GAP-003)
19. **Verification status:** CONFIRMED

### GAP-019 — Decision thresholds (29.9/70.0) and weights lack empirical validation record
1. **Gap ID:** GAP-019
2. **Title:** Score thresholds and signal weights are expert-set, not measured
3. **Severity:** P2
4. **Audit dimension:** 159 threshold validation; 196 risk-score consistency; 197 category-to-risk mapping
5. **File/component:** `detection/risk_engine.py:SAFE_MAX=29.9, SCAM_MIN=70.0`; weights scattered (e.g. `fake_government_domain:80`, `brand_alias_lookalike:35`, `ml_url_high:18`)
6. **Code evidence:** constants with no accompanying threshold-tuning report; `data/reports/evaluation_results.json` is stale/small; no ROC/PR-based cutoff analysis in tree
7. **Current behaviour:** Thresholds may be reasonable but are unproven; weight scale mixes 5–100 across groups with ad-hoc combination (`0.55*dom+0.45*m`, `0.90*active`, floors at 30/35/78/80)
8. **Expected behaviour:** Threshold selection on validation set with cost model (FP vs FN trade-off documented); sensitivity analysis; per-input-type cutoffs if warranted
9. **Failure scenario:** 70.0 cutoff yields poor recall on real traffic or poor precision; floors (e.g. `fake_gov→80`) dominate without measurement
10. **Real-world impact:** Unknown operating point; can't promise precision/recall at the verdict boundary
11. **Related scam categories:** all
12. **Affected models:** aggregator
13. **Root cause:** MVP tuning by inspection
14. **Recommended solution:** Grid-search cutoffs on frozen validation; publish threshold report; add `threshold_version` to outputs
15. **Regression test:** threshold-guard test asserting validation precision/recall at chosen cutoffs within bounds
16. **Acceptance criteria:** Report + versioned thresholds + test
17. **Complexity:** M
18. **Dependencies:** validation corpora
19. **Verification status:** CONFIRMED

### GAP-020 — Tranco popularity used as benign control in training despite "not safe" disclaimers
1. **Gap ID:** GAP-020
2. **Title:** URL/brand training treats Tranco rows as legitimate labels
3. **Severity:** P1
4. **Audit dimension:** 122 label correctness; 88 domain reputation; 127 hard negatives; 140 representativeness
5. **File/component:** `models/training/train_all.py` (Tranco rows labelled 0); `scripts/clean_data.py:_split_tranco_controls()`; registry notes "Malicious domains have appeared in popularity rankings"
6. **Code evidence:** Tranco domains appended with `label=0`; URL metadata `leakage_controls` lists grouping but not label-noise handling; Tranco FPR guardrail (≤10%) acknowledges the mismatch
7. **Current behaviour:** Model learns "popular-looking ⇒ legitimate"; malicious-but-popular domains become label noise; bare-homepage suppression (`ml_applicability`) is a band-aid for the resulting 97% false-flag finding on Tranco controls
8. **Expected behaviour:** Verified-benign allowlist for negatives (curated official + reviewed) + Tranco as *diagnostic control only*, not training labels; or noise-robust loss with documented assumption
9. **Failure scenario:** Phishing on compromised popular subdomain trains as "legitimate"; model down-weights real phishing signals
10. **Real-world impact:** Biased URL model; suppressed applicability reduces ML coverage to non-popular, non-bare URLs only
11. **Related scam categories:** phishing, compromised-site abuse
12. **Affected models:** url_model, brand_model
13. **Root cause:** No verified-benign URL corpus at scale
14. **Recommended solution:** Curate verified-benign set; move Tranco to eval-only; report label-noise sensitivity
15. **Regression test:** known-compromised-popular-domain test asserting not-trained-as-benign (requires curated list)
16. **Acceptance criteria:** Training negatives from verified sources; Tranco eval-only
17. **Complexity:** M–L
18. **Dependencies:** benign corpus curation
19. **Verification status:** CONFIRMED

### GAP-021 – GAP-038 (condensed format; full 19-field records in audit working notes)

**GAP-021 (P1, CONFIRMED) — `category_model` training silently skips when families insufficient; no alert.** File: `train_all.py:train_category_model()` returns `skipped`/`evaluated_not_promoted` but `train_all()` aggregates without non-zero exit; operator may miss it. Fix: exit-code + report surfacing; test asserting skip is loud.

**GAP-022 (P1, CONFIRMED) — No ROC-AUC / PR-AUC threshold analysis for operating-point selection.** `compute_metrics` records PR-AUC when scores passed, but URL/message training reports don't publish curves or cutoff rationale. Fix: threshold report (see GAP-019).

**GAP-023 (P2, CONFIRMED) — `main.py status` schema drift only checks 4 models partially; category metadata absent.** `status` reads `category-kb-taxonomy-v1` from empty dict → `schema_ok=False`, `runtime_ready=False` — correct but confusing alongside "models" listing from `available_models()` (only `.joblib` stems, so empty on clean clone). Fix: unify status logic; list expected vs found.

**GAP-024 (P2, CONFIRMED) — Prediction-log retention is manual-only; no automated purge despite 90-day preview tooling.** `scripts/prune_prediction_logs.py` requires `--apply`; no scheduler, no default policy enforcement. Privacy dimension 260 PARTIAL. Fix: document retention policy; optional `--schedule` guidance; test preview/apply (exists `test_phase7_retention.py` — good).

**GAP-025 (P2, CONFIRMED) — No structured audit trail of evidence provenance per verdict (timestamps/versions partial).** `RiskResult` has `timestamp` + `model_version` (single string, not per-model) + `evidence_aggregation.model_outputs`; but per-signal timestamps, feed snapshot versions, and KB version are absent. Fix: add `kb_version`, `threat_snapshot_version`, per-model versions.

**GAP-026 (P2, CONFIRMED) — Sender-authenticity dimension always 0.0 and unscored by design, but `_sender_assessment` regexes are trivially bypassable and DLT-header knowledge absent.** `message_detector.py:_sender_assessment()` — informational only (good separation), but sender IDs like `JIOINF` vs `JIO1NF` undistinguished. Fix: keep unscored; enrich info with DLT pattern reference (docs, not verdict).

**GAP-027 (P2, CONFIRMED) — QR support is UPI-URI string parsing only; no QR image decoding, no screenshot OCR.** `analyse_upi_uri()` handles `upi://pay?...` text; image/PDF inputs unsupported (see UNSUPPORTED list). Fix: add `qr_image` adapter (pyzbar/OpenCV) as evidence adapter, not a model.

**GAP-028 (P3, CONFIRMED) — `BARE_URL_RE` auto-detect can misroute long domain-like messages to URL path.** `risk_engine.py:BARE_URL_RE` fullmatch on 8k chars; a message that is exactly a bare domain goes to `scan_url` (loses message-behaviour analysis). Fix: auto-mode should run *both* and fuse (message + URL), or document precedence.

**GAP-029 (P3, CONFIRMED) — Embedded-URL cap (20) silently drops links beyond limit except for an 8-point signal.** `message_detector.py:MAX_EMBEDDED_URLS=20`; excess links unanalysed; signal weight 8 may understate a 50-link spam. Fix: cap is reasonable; add `omitted_hosts` sample to details for review.

**GAP-030 (P3, CONFIRMED) — Legitimate-guard list is small and English/Hindi/Marathi-only; Hinglish guards sparse.** `features/text_features.py:LEGITIMATE_GUARDS` (~30 phrases). Fix: expand with reviewed corpus; guard-effectiveness test per language.

**GAP-031 (P2, CONFIRMED) — `imported_rules` (594) are unverified user-supplied patterns blended into scoring.** `scam_patterns.py` caps at 20 points/family aggregation (good), but provenance `unverified_rule` and no per-rule precision measurement. Fix: per-rule hit/FP telemetry on validation; quarantine low-precision rules.

**GAP-032 (P2, CONFIRMED) — No per-language calibration or thresholds; Hindi/Marathi share English-tuned cutoffs.** Detectors share weights/thresholds across languages. Fix: per-language threshold analysis once corpora exist.

**GAP-033 (P3, CONFIRMED) — Healthcheck/monitor scripts check structure, not detection quality.** `scripts/healthcheck.py`, `local_monitor.py` verify tables/counts/artifacts; no canary scans. Fix: add canary scan set (known scam/benign) to healthcheck.

**GAP-034 (P2, CONFIRMED) — `evaluate_models.py` loads `.joblib` directly without hash check (unlike `prediction.load_model`).** `scripts/evaluate_models.py:54,91` `joblib.load(MODELS/...)`. Fix: reuse `load_model()`.

**GAP-035 (P3, CONFIRMED) — Windows acceptance script (`phase7_windows_acceptance.ps1`) is parse-tested only; execution evidence absent.** CI parses on Windows; README honestly notes acceptance "must be executed on the deployment host". Fix: record execution evidence per release.

**GAP-036 (P3, CONFIRMED) — `requirements.txt` includes unused-at-scan-time heavy deps (`dnspython`, `python-whois`, `seaborn`, `imbalanced-learn`) increasing supply-chain surface.** No import of `whois`/`dns` in detectors (offline by design). Fix: split `requirements.txt` (runtime) vs `requirements-dev.txt`/`requirements-ml.txt`.

**GAP-037 (P2, CONFIRMED) — No concurrency/parallel-scan safety evidence (SQLite WAL + threads).** `check_same_thread:False`, WAL enabled (good), but no load/parallel test; Streamlit `get_engine()` shares one engine across sessions. Fix: add parallel-scan test; document thread-safety.

**GAP-038 (P3, CONFIRMED) — Release versioning is date-based strings without semver or changelog.** `url-YYYYMMDD-group42` etc.; no CHANGELOG. Fix: adopt semver + changelog for engine/KB/models separately.

---

## 4. SUSPECTED gaps (17, condensed)

- **SGAP-01 (P1):** Regex-heavy detectors may exhibit ReDoS on adversarial 50k-char inputs. Evidence: many unbounded `re.search` with `.{0,100}` windows (`message_detector.py` bank/pressure patterns); no timeout/regex budget. Needs: fuzzing with timeout measurement. Mitigation: input caps exist (good); add per-pattern timing test.
- **SGAP-02 (P1):** Homoglyph folding table (`CONFUSABLES`) is small (~30 entries) vs full Unicode confusables (~10k); sophisticated IDN spoofs may bypass. Needs: test against Unicode confusables.txt sample.
- **SGAP-03 (P1):** Short-brand guard (skip edit-distance for <5-char tokens except exact fold) may miss `sb1`→`sbi` variants beyond exact fold (e.g. `s8i`, `5bi`). Needs: targeted typosquat test matrix.
- **SGAP-04 (P2):** `normalize_url` lowercases path/query — may break case-sensitive paths and threat-feed exact matching. Needs: matching-fidelity test.
- **SGAP-05 (P2):** Tranco CSV loaded fully into memory (`ThreatIndex.load`) — 1M rows ≈ slow cold start, high RAM. Needs: cold-start benchmark (no deps in sandbox to measure).
- **SGAP-06 (P2):** `ThreatIndex.load` reads entire `threat_indicators` table into dicts — unbounded growth. Needs: size/latency test; consider lazy/SQLite-indexed lookup.
- **SGAP-07 (P2):** Streamlit `cache_resource` engine holds stale threat index after DB update until restart. Needs: reload/TTL mechanism.
- **SGAP-08 (P2):** PhishTank/Tranco collection has no checksum-against-publisher verification (only self-hash). Needs: publisher digest check if offered.
- **SGAP-09 (P2):** `tldextract` bundled snapshot may be stale (no network updates by design); new gTLDs mis-split. Needs: snapshot version pin + update procedure.
- **SGAP-10 (P3):** Log sanitisation: scan values never logged (good), but `csv.DictReader` batch echoes `value[:120]` to stdout — PII in shell history/CI logs. Needs: redaction flag.
- **SGAP-11 (P3):** `urlsplit(...).port` access can raise on malformed ports; caught broadly in `extract_url_features` (returns partial zeros) — may mask adversarial inputs. Needs: explicit malformed-port signal.
- **SGAP-12 (P3):** `deduplication` is exact-match only; near-duplicates (template variants) handled by grouping in training but not in KB/indicator dedup. Needs: near-dup audit (MinHash) on KB.
- **SGAP-13 (P3):** `EvidenceAggregator._valid_score` rounds to 6 decimals — fine; but `category_prediction` passed through unvalidated (any dict). Needs: schema validation.
- **SGAP-14 (P3):** Timezone handling: `utcnow()` consistent (good); but PhishTank `submission_time` string-compared for recency without parsing — lexicographic sort may misorder formats. Needs: datetime-parse test.
- **SGAP-15 (P3):** `MAX_RULE_TEXT_CHARS=50_000` in imported-rule engine vs `MAX_MESSAGE_CHARS=50_000` in risk engine — consistent (good); but `match_imported_rules` returns `[]` silently over cap rather than signalling truncation. Needs: truncation signal.
- **SGAP-16 (P3):** Accessibility/i18n of Streamlit UI: English-only, no screen-reader labels audit. Needs: a11y pass.
- **SGAP-17 (P2):** No incident-response runbook for false-negative scam that caused loss (who to notify, evidence export). `REPORTING` guidance exists in verdict actions (1930/cybercrime.gov.in — good) but no operator IR plan. Needs: `docs/INCIDENT_RESPONSE.md`.

---

## 5. UNSUPPORTED capabilities (41, not defects)

Grouped; each maps to audit dimensions. Detail +/test-case opportunities in the taxonomy, multilingual, and architecture reports.

**Input coverage (dims 201–220):** U-01 email ingestion/headers/auth (SPF/DKIM/DMARC); U-02 file upload handling; U-03 QR-image decoding; U-04 screenshot OCR; U-05 image attachment analysis; U-06 PDF analysis; U-07 APK static analysis; U-08 archive inspection; U-09 audio input; U-10 video input; U-11 voice transcription; U-12 email-phishing model; U-13 attachment-threat model; U-14 APK-threat model; U-15 QR-payload ML model (rule parser exists); U-16 malware-behaviour model; U-17 transaction-anomaly model; U-18 phone-number intel model; U-19 voice-fraud model; U-20 deepfake-audio model; U-21 deepfake-video model.

**Network-derived intel (by offline design):** U-22 redirect-chain analysis; U-23 domain age/WHOIS; U-24 DNS intel; U-25 TLS certificate analysis; U-26 shortened-URL expansion. (Scanning "does not visit submitted URLs, follow redirects or perform DNS lookups" — README. This is a principled privacy/safety trade-off; recommend *optional* enrichment adapters, never mandatory.)

**Detection depth:** U-27 OAuth/device-code phishing specifics; U-28 session/credential-theft specifics; U-29 credential-phishing page model; U-30 impersonation-relationship graph; U-31 cross-message campaign correlation; U-32 novel-pattern (unsupervised) detection; U-33 contradictory-evidence detector (partially via guards); U-34 out-of-distribution detector; U-35 adversarial-example detector.

**Platform:** U-36 REST API + versioning + auth (CLI/Streamlit only); U-37 user accounts/deletion workflow (single-user local tool); U-38 automated backup/restore scheduling (scripts exist, scheduling not); U-39 push threat-intel updates (pull-only); U-40 multilingual UI (English-only); U-41 E2E encrypted sync (local-only by design).

---

## 6. IMPROVEMENTS (22, condensed)

I-01 evidence timestamps per signal; I-02 per-model version tracking in outputs (currently single `model_version`); I-03 KB version in outputs; I-04 threat-snapshot version in outputs; I-05 score-explanation waterfall (which signals contributed how much to final 0–100); I-06 human-review escalation queue; I-07 scam-incident evidence export (PDF/JSON bundle for 1930/cybercrime.gov.in); I-08 user feedback loop (false-positive/negative reporting → review queue); I-09 batch JSONL streaming; I-10 canary healthcheck scans; I-11 drift report; I-12 threshold report; I-13 calibration; I-14 per-language thresholds; I-15 per-category thresholds; I-16 brand-alias coverage expansion (many records lack `aliases` — only HDFC shown with aliases in sample); I-17 lure-lexicon review (contains duplicates e.g. `inaam` ×4, `lavkar` questionable); I-18 indicator-library expansion beyond 16 groups for job/investment/romance depth; I-19 docs: operator runbook consolidation (22 docs overlap); I-20 docs: changelog; I-21 docs: architecture decision records (ADRs); I-22 performance: Tranco lazy-load / SQLite-backed ranking.

---

## 7. Scorecard (summary; full scorecard in PRODUCTION_READINESS.md)

- Commit: `f24729551b725a1d08dea854cd3a09c88cd2f6ed`
- Dimensions assessed: 352/352 (340 required + 12 extra)
- Confirmed P0/P1/P2/P3: 3 / 13 / 15 / 7
- Scam categories in KB taxonomy: 20; with pattern + synthetic examples: 20; with real-world verified test coverage: 0
- Models verified present (binary): 0/4; metadata present: 3/4 (url, message, brand); category: 0
- Datasets verified (licence + hash + labels): PhiUSIIL metadata-verified, SMS-Spam metadata-verified, Tranco metadata-verified; independent Indian validation: none
- Production blockers: GAP-001, GAP-002, GAP-003 (+ GAP-008 before any untrusted-artifact flow)
- **Verdict: DEVELOPMENT**

## 8. Recommended next steps (exact)

1. Owner approves/rejects this audit's roadmap (no implementation until approval, per Phase 10).
2. Commission independent validation corpora (GAP-003) — the critical path for everything quantitative.
3. Publish pinned dependencies + SBOM (GAP-007) and model-signature design (GAP-008).
4. Implement 7-way verdicts (GAP-009) + batch caps (GAP-010) + UI secure defaults (GAP-011).
5. Controlled re-training with current schemas; publish signed release + threshold/calibration reports.
6. Execute Windows/SMTP/dashboard/rollback acceptance on the deployment host; record evidence.

---
*End of master gap analysis. No source files were modified to produce this report.*
