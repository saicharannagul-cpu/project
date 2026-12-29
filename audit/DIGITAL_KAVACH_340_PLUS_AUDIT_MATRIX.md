# DIGITAL KAVACH — 340+ DIMENSION AUDIT MATRIX

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29
**Status key:** ✅ PASS (implemented + evidenced) · 🟡 PARTIAL (implemented with gaps) · 🔴 FAIL (implemented but broken/inadequate) · ⬜ MISSING (not implemented) · ➖ N/A-BY-DESIGN (out of scope with rationale)
**Finding refs:** GAP-xxx = confirmed, SGAP = suspected, U-xx = unsupported, I-xx = improvement (see MASTER_GAP_ANALYSIS.md).

## A. Scam taxonomy & intel coverage (1–50)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 1 | Banking impersonation | 🟡 | Pattern IN-BANK-001 + bank convergence rules (`message_detector.py`); brand engine; synthetic-only examples |
| 2 | KYC fraud | 🟡 | IN-KYC-001 + `kyc_block_threat_with_link` deterministic rule; synthetic-only |
| 3 | Credit card fraud | 🟡 | Covered via credential_request indicators + banking pattern; no card-specific pattern ID |
| 4 | Debit card fraud | 🟡 | Same as #3; account_pressure regex includes debit card |
| 5 | Loan fraud | 🟡 | IN-LOAN-001 exists; depth limited (16-indicator library) |
| 6 | UPI collect-request | 🟡 | `upi_collect_to_receive_refund` + `collect_intent_marked_as_receive` UPI rule; no VPA reputation (U-15/U-18) |
| 7 | QR payment fraud | 🟡 | `analyse_upi_uri()` parses pa/am; IN-QR-001; no QR *image* decode (U-03) |
| 8 | Fake payment screenshot | ⬜ | No image/OCR pipeline (U-04/U-05) |
| 9 | Refund manipulation | 🟡 | Refund lure tokens + UPI rules; no transaction verification |
| 10 | Govt subsidy fraud | 🟡 | IN-GOV-001 + fake-gov domain rule (strong, weight 80) |
| 11 | Digital arrest | 🟡 | IN-DA-001; I4C advisory behaviour cited (2025-03-06); synthetic examples |
| 12 | Fake police notices | 🟡 | threat_legal indicators; no notice-document analysis |
| 13 | Fake court notices | 🟡 | Same as #12; e-challan convergence rule covers adjacent case |
| 14 | RTO/e-Challan | 🟡 | `pattern_IN-ECHALLAN-001` synthetic regression rule (narrow 4-way convergence) |
| 15 | Electricity disconnection | 🟡 | IN-ELEC-001; lure lexicon |
| 16 | Aadhaar/PAN impersonation | 🟡 | IN-GOV-001 + fake_kyc family; no ID-format validation |
| 17 | SIM deactivation | 🟡 | IN-SIM-001 |
| 18 | SIM swap | 🟡 | Same pattern; no telco-signal integration (correctly out of scope) |
| 19 | Investment/stock fraud | 🟡 | IN-INV-001; no dedicated investment model (candidate, see NEW_MODEL_JUSTIFICATION) |
| 20 | Crypto fraud | 🟡 | Via investment pattern; no chain analysis (out of scope) |
| 21 | Ponzi/pyramid | 🟡 | Via investment/job patterns; shallow |
| 22 | Task-based investment | 🟡 | IN-JOB-001 overlaps; shallow |
| 23 | Fake employment offers | 🟡 | IN-JOB-001 |
| 24 | Recruitment-fee fraud | 🟡 | Via job pattern + payment indicators |
| 25 | Work-from-home fraud | 🟡 | IN-JOB-001 |
| 26 | E-commerce fraud | 🟡 | IN-ECOM-001 |
| 27 | Fake shopping websites | 🟡 | Domain/brand detectors; no site-content analysis (offline) |
| 28 | Parcel/courier fraud | 🟡 | IN-COURIER-001 + `delivery_details_update_link` rule |
| 29 | Fake customs charges | 🟡 | Via courier pattern + threat_legal (customs token) |
| 30 | Fake customer support | 🟡 | IN-CC-001; remote-access indicators |
| 31 | Romance scams | 🔴 | No romance pattern ID in 20-pattern KB; only generic pressure/payment |
| 32 | Sextortion/blackmail | 🔴 | No dedicated pattern; adjacent via threat_legal only |
| 33 | Family emergency impersonation | 🔴 | No dedicated pattern (IN-WA-001 covers WhatsApp impersonation mechanics, not emergency pretext) |
| 34 | CEO/BEC | 🔴 | No BEC pattern; email unsupported (U-01) |
| 35 | WhatsApp impersonation | 🟡 | IN-WA-001 |
| 36 | Telegram investment fraud | 🟡 | Via investment pattern; no platform-specific handling |
| 37 | Social-media impersonation | 🟡 | IN-SOC-001; no profile/image analysis |
| 38 | Lottery/prize scams | 🟡 | Lure tokens (prize/lottery/winner); no dedicated pattern ID |
| 39 | Advance-fee fraud | 🟡 | Via payment + job/loan patterns |
| 40 | Charity/donation fraud | 🔴 | No dedicated pattern |
| 41 | Insurance fraud | 🟡 | IN-INS-001 |
| 42 | Education/admission fraud | 🟡 | IN-EDU-001 |
| 43 | Travel/ticket fraud | 🔴 | No dedicated pattern |
| 44 | Rental/property fraud | 🔴 | No dedicated pattern |
| 45 | International phishing | 🟡 | PhishTank/OpenPhish feeds + URL detector; English-centric |
| 46 | AI voice-cloning | ⬜ | IN-AI-001 is text-description only; no audio analysis (U-09/U-19/U-20) |
| 47 | Deepfake video | ⬜ | Same; no video analysis (U-10/U-21) |
| 48 | OAuth/device-code phishing | ⬜ | No OAuth-specific rules (U-27) |
| 49 | Session/credential theft | 🟡 | Credential-token URL features; no session intel (U-28) |
| 50 | Emerging categories | 🔴 | No novelty detector (U-32); taxonomy v1.0 static since 2026-12-14 |

## B. Model architecture & separation (51–75)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 51 | URL model responsibility | 🟡 | Clear (URL-string → phishing-like score) but binary missing (GAP-001), schema drift (GAP-006) |
| 52 | Message model responsibility | 🟡 | Clear (text → scam-like score); synthetic-data limits (GAP-002) |
| 53 | Brand model responsibility | 🔴 | Intended lookalike scorer; trained synthetic-only (GAP-005); deterministic engine is the real detector |
| 54 | Category model responsibility | 🔴 | Designed (descriptive classifier, never verdict) but unshipped (GAP-004) |
| 55 | Need independent UPI model | 🟡 | ANALYSIS: recommend rule-engine + VPA-reputation adapter first, ML later (see JUSTIFICATION) |
| 56 | Social-engineering model | 🟡 | Current pattern engine + convergence rules cover basics; recommend keeping as engine, not new ML |
| 57 | Govt-impersonation model | 🟡 | fake-gov rule (weight 80) effective for domains; message-side via IN-GOV-001; no separate ML justified yet |
| 58 | Investment-fraud model | 🟡 | Candidate justified at stage 2 (see JUSTIFICATION); today pattern-only |
| 59 | Job-fraud model | 🟡 | Same as #58 |
| 60 | Phone-number model | ⬜ | No number intel (U-18); sender assessment is informational only (good separation) |
| 61 | Email-phishing model | ⬜ | No email pipeline (U-01/U-12) |
| 62 | QR-payload model | 🟡 | Rule parser exists; ML not justified (see JUSTIFICATION) |
| 63 | APK-threat model | ⬜ | Unsupported (U-07/U-14) |
| 64 | Attachment-threat model | ⬜ | Unsupported (U-05/U-06/U-13) |
| 65 | Malware-behaviour model | ⬜ | Unsupported (U-16); URLhaus feed gives URLs, not behaviour |
| 66 | Transaction-anomaly model | ⬜ | Unsupported (U-17); no transaction data source |
| 67 | Multilingual specialist | 🔴 | Single model with KB features; no per-language heads/thresholds (GAP-032) |
| 68 | Voice-fraud model | ⬜ | Unsupported (U-19) |
| 69 | Deepfake specialists | ⬜ | Unsupported (U-20/U-21) |
| 70 | Responsibility overlap | 🟡 | Overlap managed: URL vs domain vs brand have distinct signals; message embeds URL as separate group (good); brand ML + deterministic overlap is redundant (GAP-005) |
| 71 | Dependency/coupling | ✅ | Detectors composable; graceful `None` on missing models; aggregator decoupled |
| 72 | Input compatibility | 🟡 | Schema guards present (good); URL schema drift trips guard (GAP-006) |
| 73 | Output compatibility | ✅ | Typed `Signal`/`DetectionResult`/`RiskResult`; `_valid_score` sanitises |
| 74 | Orchestration | ✅ | `RiskEngine` central; `scan()` routes auto/url/message/qr |
| 75 | Lifecycle management | 🟡 | Archive/rollback primitives exist (`release_manager.py`); no promotion policy wired to metrics (GAP-021); no signatures (GAP-008) |

## C. Feature engineering (76–115)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 76 | URL lexical | ✅ | Lengths, counts, ratios, entropy (`url_features.py`) |
| 77 | URL structural | ✅ | Subdomains, ports, slashes, query params, encoding |
| 78 | URL entropy | ✅ | `host_entropy`, `url_entropy` (Shannon) |
| 79 | Suspicious subdomains | 🟡 | `num_subdomains` + deep-chain signal; no DGA scoring |
| 80 | Unicode homographs | 🟡 | `fold_homoglyphs` + homoglyph match; small table (SGAP-02) |
| 81 | Punycode | ✅ | `has_punycode` + `punycode_host`/`brand_punycode` signals |
| 82 | IP-address URL | ✅ | `has_ip_host` + `ip_literal_host` (weight 35) |
| 83 | Shortened URL | 🔴 | No shortener list / expansion (offline; U-26). Bit.ly etc. unscored structurally |
| 84 | Redirect chain | ➖ | N/A-BY-DESIGN offline (U-22) |
| 85 | Domain age/registration | ➖ | N/A-BY-DESIGN offline (U-23); `python-whois` dep unused (GAP-036) |
| 86 | DNS intel | ➖ | N/A-BY-DESIGN offline (U-24); `dnspython` dep unused (GAP-036) |
| 87 | TLS analysis | ➖ | N/A-BY-DESIGN offline (U-25) |
| 88 | Domain reputation | 🟡 | Tranco (weak, bounded) + verified-domains; correctly not a safety proof |
| 89 | Brand-domain similarity | ✅ | `analyse_brand()` edit-distance + folding + deceptive-subdomain |
| 90 | Typosquatting | 🟡 | Edit distance ≤1–2; short-token limits (SGAP-03) |
| 91 | Lookalike domains | 🟡 | Deterministic strong; ML weak (GAP-005) |
| 92 | Urgency analysis | ✅ | pressure_deadline indicators + multi-group logic |
| 93 | Threat/coercion language | ✅ | threat_legal indicators |
| 94 | Payment-request analysis | ✅ | payment group + UPI rules |
| 95 | OTP/PIN solicitation | ✅ | credential_request + `explicit_otp_disclosure_request` (weight 40) |
| 96 | Credential-request analysis | ✅ | Same; high-risk group logic |
| 97 | Sender identity | 🟡 | Informational only (correct); shallow patterns (GAP-026) |
| 98 | Phone-number reputation | ⬜ | U-18 |
| 99 | UPI ID analysis | 🟡 | `UPI_ID_RE` + payment-pressure weak signal (weight 5); no VPA validation/reputation |
| 100 | QR payload analysis | 🟡 | `analyse_upi_uri()` param parse; no image decode (GAP-027) |
| 101 | Email headers | ⬜ | U-01 |
| 102 | Email auth (SPF/DKIM) | ⬜ | U-01 |
| 103 | Attachment metadata | ⬜ | U-05/U-06 |
| 104 | APK metadata | ⬜ | U-07 |
| 105 | Permission-abuse combos | ⬜ | U-07 (no APK pipeline) |
| 106 | Accessibility abuse | ⬜ | U-07 |
| 107 | SMS-reading abuse | ⬜ | U-07 |
| 108 | Notification-access abuse | ⬜ | U-07 |
| 109 | Overlay abuse | ⬜ | U-07 |
| 110 | Remote-access app indicators | 🟡 | remote_access indicator group (AnyDesk etc. via text); no app-binary analysis |
| 111 | Transaction anomaly | ⬜ | U-17 |
| 112 | Social-eng. relationship | 🟡 | Convergence rules (bank revalidation, brand-link, e-challan); no graph (U-30) |
| 113 | Cross-message correlation | ⬜ | U-31 |
| 114 | Novel-pattern detection | ⬜ | U-32 |
| 115 | Contradictory evidence | 🟡 | Legitimate guards partially (GAP-030); no general contradiction engine (U-33) |

## D. Dataset quality & training (116–150)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 116 | Source verification | 🟡 | Registry with evidence URLs; PhiUSIIL/SMS/Tranco metadata-verified; I4C/CERT-In unverified (honest) |
| 117 | Licensing | 🟡 | Per-source licence fields; Tranco mixed-input, OpenPhish non-commercial, URLhaus restrictions flagged |
| 118 | Collection reproducibility | ✅ | `collect_data.py` + reports with hashes; force/reuse logic |
| 119 | Freshness | 🟡 | Feeds hourly/12h/5min per publisher; static datasets 2011–2024; KB static since Dec-14 |
| 120 | Completeness | 🔴 | No real Indian message corpus; LegitPhish not downloaded (403); URLhaus keyless retired |
| 121 | Schema consistency | ✅ | Validators per source (`validators.py`) |
| 122 | Label correctness | 🟡 | PhiUSIIL mapping tested; Tranco-as-benign is label noise (GAP-020) |
| 123 | Label ambiguity | 🟡 | Conflicting-label groups dropped (good); no ambiguous class |
| 124 | Duplicate detection | ✅ | `deduplication.py` exact + conflict handling |
| 125 | Near-duplicate detection | 🟡 | Template/pattern grouping in splits (good); no MinHash audit (SGAP-12) |
| 126 | Class imbalance | ✅ | `class_weight=balanced`; stratified/grouped splits |
| 127 | Hard negatives | 🟡 | `indian_hard_negatives.csv` (60 rows) committed; small |
| 128 | Synthetic contamination | 🔴 | Message: 152 synthetic/5311; brand: 100% synthetic positives (GAP-005); holdout synthetic (GAP-002) |
| 129 | Train/test leakage | ✅ | Grouped splits by domain/template (strong); overlap filters |
| 130 | Entity leakage | ✅ | Domain-group + brand-family + template grouping |
| 131 | Temporal leakage | 🟡 | No PhiUSIIL timestamps (impossible); PhishTank recency diagnostic; temporal audit tooling ready |
| 132 | Train/val/test separation | ✅ | URL 60/20/20 groups; message StratifiedGroupKFold; category group split |
| 133 | Multilingual coverage | 🔴 | Synthetic en/hi/mr + tiny Hinglish; 0 real Indian rows |
| 134 | Hindi coverage | 🔴 | Synthetic only |
| 135 | Marathi coverage | 🔴 | Synthetic only |
| 136 | Hinglish coverage | 🔴 | ~8 holdout rows synthetic; "especially small" per README |
| 137 | Romanised coverage | 🔴 | Same as #136 |
| 138 | International languages | ⬜ | None (English + Indian focus; acceptable scope) |
| 139 | Scam category coverage | 🟡 | 20 taxonomy categories with patterns; 6+ missing (romance, BEC, charity, travel, rental — see A) |
| 140 | Representativeness | 🔴 | 2011 English SMS + synthetic + historical URLs ≠ 2026 Indian traffic |
| 141 | Annotation quality | 🔴 | No human annotation process executed |
| 142 | Human-review process | 🔴 | Templates only (GAP-003) |
| 143 | Dataset versioning | 🟡 | Hashes in reports/provenance; no DVC/data-version control |
| 144 | Dataset hashes | ✅ | SHA-256 in collection reports + training provenance |
| 145 | Training reproducibility | 🟡 | Seeds + provenance + versions recorded; unpinned deps undermine (GAP-007) |
| 146 | Hyperparameter tracking | 🟡 | Candidate grids in code + comparison JSONs; no experiment tracker |
| 147 | Feature schema versioning | 🟡 | `message-kb-taxonomy-v1` etc. enforced (good); URL drift unhandled socially (GAP-006) |
| 148 | Artifact integrity | 🔴 | Hash check present but self-referential; no signatures (GAP-008); binaries missing (GAP-001) |
| 149 | Metadata validation | 🟡 | `status` checks schemas; category missing (GAP-004); no JSON-schema files |
| 150 | Training failure handling | 🟡 | Category skip is silent-ish (GAP-021); other paths raise appropriately |

## E. Evaluation & prediction reliability (151–180)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 151 | Precision | 🟡 | Computed on synthetic/historical splits; no real-world precision |
| 152 | Recall | 🟡 | Same |
| 153 | F1 | 🟡 | Same (message holdout F1 0.80, n=14) |
| 154 | False-positive measurement | 🟡 | FPR + Tranco guardrail (≤10%); holdout FPR 0.20 fails intuitive bar |
| 155 | False-negative measurement | 🟡 | FNR computed; real-world FNR unknown |
| 156 | PR-AUC | 🟡 | `compute_metrics` supports; reported inconsistently |
| 157 | ROC-AUC suitability | 🟡 | Correctly de-emphasised for imbalanced; PR-AUC preferred (good); GAP-022 |
| 158 | Calibration | 🔴 | Explicitly uncalibrated (GAP-018) |
| 159 | Threshold validation | 🔴 | Expert-set, unmeasured (GAP-019) |
| 160 | Per-category performance | 🔴 | Category model unshipped; no per-scam-category eval |
| 161 | Per-language performance | 🟡 | `test_by_language`/`holdout_by_language` implemented in training (good) but on synthetic |
| 162 | Temporal performance | 🔴 | No time-split eval on primary datasets; tooling ready |
| 163 | Unseen-scam evaluation | 🔴 | No holdout-family eval reported (grouping enables it; not executed on real data) |
| 164 | Adversarial evaluation | ⬜ | None (see ADVERSARIAL_TEST_REPORT) |
| 165 | Model disagreement | 🟡 | Signals preserved separately; no explicit disagreement resolver |
| 166 | Confidence interpretation | 🔴 | Heuristic ladder misread as probability (GAP-018) |
| 167 | Out-of-distribution detection | ⬜ | U-34 (bare-homepage suppression is a narrow OOD guard — good instance, not general) |
| 168 | Inference timeout | 🔴 | No per-model timeout; batch unbounded (GAP-010) |
| 169 | Missing artifact handling | ✅ | Graceful `None` + rules fallback (strong) |
| 170 | Invalid output handling | ✅ | `_valid_score`, `_positive_class_index` guards (strong) |
| 171 | Drift detection | 🔴 | None (GAP-017) |
| 172 | Regression detection | 🔴 | None (GAP-017) |
| 173 | Inference latency | 🟡 | `inference_ms_per_1000` recorded in training; no serving SLO/test |
| 174 | Memory consumption | 🔴 | No budget/test; Tranco 1M in-memory risk (SGAP-05) |
| 175 | CPU performance | 🔴 | No benchmark |
| 176 | Cold-start behaviour | 🔴 | No measurement; ThreatIndex load cost unknown (SGAP-05/06) |
| 177 | Concurrent inference | 🔴 | No test (GAP-037) |
| 178 | Deterministic reproducibility | 🟡 | Seeds fixed; `status` deterministic; regex/model deterministic; Tranco sampling seeded |
| 179 | Calibration drift | 🔴 | No calibration → no drift tracking (GAP-017/018) |
| 180 | Prediction traceability | 🟡 | Logs store verdict/score/indicators/model_version (good); missing per-model versions, KB/snapshot versions (GAP-025) |

## F. Evidence aggregation & verdicts (181–200)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 181 | Evidence provenance | 🟡 | Per-signal `source` strings (good); feed snapshot version missing |
| 182 | Evidence confidence | ✅ | Per-signal confidence + group semantics |
| 183 | Evidence freshness | 🔴 | No feed timestamps in outputs; no staleness warning |
| 184 | Evidence duplication | ✅ | Double-count guards documented (ML signal once; official-match override) |
| 185 | Correlated outputs | 🟡 | Combination formula ad-hoc; correlation-aware weighting absent (I) |
| 186 | Conflicting evidence | 🟡 | Guards reduce score; no explicit conflict resolver |
| 187 | Missing evidence | 🟡 | `uncertainty[]` lists unavailable models (good) |
| 188 | Insufficient evidence | 🔴 | No distinct verdict (GAP-009) |
| 189 | SAFE criteria | 🔴 | Score ≤29.9 → SAFE even with weak positives (mitigated by softer action text); should be SAFE_WITH_SUFFICIENT_EVIDENCE only on allowlist+guards |
| 190 | SCAM criteria | 🟡 | ≥70 + floors; unmeasured (GAP-019) |
| 191 | SUSPICIOUS criteria | 🟡 | (29.9,70); decision-floor for high-risk+corroboration (good) |
| 192 | UNVERIFIED criteria | 🟡 | URL-SAFE→UNVERIFIED + error path; message-SAFE stays SAFE (inconsistent — GAP-009) |
| 193 | INVALID_INPUT handling | 🔴 | Empty → score 0 (SAFE-leaning); over-limit raises ValueError (uncaught in batch) — GAP-009 |
| 194 | Model failure propagation | ✅ | Failure → `None`/omitted, never low-risk (strong: "must never be interpreted as low risk" satisfied) |
| 195 | Aggregation calibration | 🔴 | Uncalibrated (GAP-018) |
| 196 | Risk-score consistency | 🟡 | Bounded 0–100, deterministic; formula complexity unvalidated (GAP-019) |
| 197 | Category-to-risk mapping | ✅ | Category explicitly never adds risk (strong, correct) |
| 198 | Explainable verdicts | ✅ | `_explain()` per-group + guards + decision-floor notes (strong) |
| 199 | Human-review escalation | ⬜ | No queue/workflow (I-06) |
| 200 | Evidence audit trail | 🟡 | Prediction logs + aggregation dict; per-signal timestamps absent (GAP-025) |

## G. Application & input coverage (201–220)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 201 | SMS ingestion | 🟡 | Plain-text message path (no SMS API — correct for local tool) |
| 202 | WhatsApp text | 🟡 | Same text path; no WA API (correct) |
| 203 | Telegram text | 🟡 | Same |
| 204 | Email ingestion | ⬜ | U-01 (no parser, headers, auth) |
| 205 | Browser URL ingestion | 🟡 | Manual paste; no extension (acceptable scope) |
| 206 | Manual URL input | ✅ | CLI + UI |
| 207 | Bulk scanning | 🟡 | CSV batch exists; unbounded (GAP-010) |
| 208 | File upload handling | ⬜ | U-02 |
| 209 | QR-image decoding | ⬜ | U-03 (GAP-027) |
| 210 | Screenshot OCR | ⬜ | U-04 |
| 211 | Image attachment analysis | ⬜ | U-05 |
| 212 | PDF analysis | ⬜ | U-06 |
| 213 | APK static analysis | ⬜ | U-07 |
| 214 | Archive inspection | ⬜ | U-08 (+ zip handling in collect has no zip-bomb guard — see Security audit) |
| 215 | Audio input | ⬜ | U-09 |
| 216 | Video input | ⬜ | U-10 |
| 217 | Voice transcription | ⬜ | U-11 |
| 218 | Input encoding handling | ✅ | UTF-8 + NFKC + `errors=replace`/`backslashreplace` (strong) |
| 219 | Malformed input handling | ✅ | Exception boundaries per detector + `_error_result` (strong) |
| 220 | Max input-size enforcement | 🟡 | Scan paths capped (good); batch uncapped (GAP-010) |

## H. Cybersecurity & app security (221–245)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 221 | OWASP review | 🟡 | See SECURITY_AUDIT.md: injection low, deserialisation P1, UI auth missing |
| 222 | Dependency vuln review | 🔴 | No audit step; unpinned (GAP-007) |
| 223 | Secrets management | ✅ | Env-only; `.env` git-ignored; keys never logged (PhishTank URL redacted in reports) |
| 224 | Authentication | 🔴 | None on UI/CLI (GAP-011); acceptable for single-user CLI, not for networked UI |
| 225 | Authorisation | ➖ | N/A single-user local tool (no roles) |
| 226 | API access control | ➖ | N/A (no API; U-36) |
| 227 | Rate limiting | 🔴 | None (GAP-011) |
| 228 | Request validation | ✅ | Type + length validation (`_validate_scan_input`) |
| 229 | SQL injection | ✅ | Parameterised values; identifier hygiene fix recommended (GAP-016) |
| 230 | Path traversal | ✅ | Model-name regex + parent check; release-ID validation (strong) |
| 231 | File-upload security | ➖ | N/A (no uploads; U-02) |
| 232 | Archive decompression | 🔴 | `ZipFile.read` without size/member guard in collect/update (zip-bomb risk — see Security audit) |
| 233 | Malware sandbox isolation | ➖ | N/A (no malware execution; must stay that way) |
| 234 | Resource exhaustion | 🟡 | Scan caps good; batch/Tranco-load unbounded (GAP-010, SGAP-05) |
| 235 | DoS resistance | 🟡 | Same; ReDoS suspected (SGAP-01) |
| 236 | DB access security | ✅ | ORM + parameterised; file-perm hardening needed (GAP-014) |
| 237 | Sensitive-data exposure | ✅ | No raw text in logs; error messages type-only (strong) |
| 238 | Local data encryption | 🔴 | Plaintext SQLite (GAP-014) |
| 239 | Temporary-file cleanup | 🟡 | `.tmp`/`part` cleanup in finally blocks (good); staging DB in tempdir persists after success |
| 240 | Log sanitisation | 🟡 | Engine logs clean; batch stdout echoes 120 chars (SGAP-10) |
| 241 | Supply-chain security | 🔴 | Unpinned, no hashes/SBOM/signatures (GAP-007/008) |
| 242 | Model-file tampering | 🔴 | Self-referential hash only (GAP-008) |
| 243 | Deserialisation risks | 🔴 | joblib/pickle (GAP-008); `evaluate_models.py` bypasses hash (GAP-034) |
| 244 | Dependency pinning | 🔴 | GAP-007 |
| 245 | Secure config defaults | 🟡 | Offline-safe, no secrets required; UI bind + batch caps need defaults (GAP-010/011) |

## I. Privacy & data governance (246–260)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 246 | Data minimisation | ✅ | No raw text/URL in logs; UI disables logging (strong) |
| 247 | Raw-message retention | ✅ | Not stored (strong) |
| 248 | URL retention | ✅ | Only threat-feed URLs (public) stored; user URLs not logged |
| 249 | Personal info handling | 🟡 | Indicator JSON may contain amounts/context; no redaction pass (see PRIVACY_AUDIT) |
| 250 | Phone-number protection | 🟡 | No number store; sender param not persisted (good); batch stdout risk (SGAP-10) |
| 251 | Financial info protection | 🟡 | UPI `pa` truncated to 80 chars in details (in-memory only, not logged — good) |
| 252 | Evidence redaction | 🔴 | No redaction utility; needed for export/sharing (I-07) |
| 253 | Consent management | ➖ | N/A single-user local tool (no data collection from others) |
| 254 | User-controlled deletion | 🟡 | Prune script exists (manual); no UI control |
| 255 | Dataset privacy | 🟡 | Synthetic + public feeds; PII review required for future real corpora (template covers) |
| 256 | Training-data provenance | ✅ | Provenance manifests with hashes (strong) |
| 257 | Data access auditing | 🔴 | No access log for DB reads |
| 258 | Backup confidentiality | 🔴 | Plaintext backups (GAP-014) |
| 259 | Privacy-safe telemetry | ✅ | No telemetry at all (strong) |
| 260 | Retention policy validation | 🟡 | Tooling exists, policy manual (GAP-024) |

## J. API, database & integration (261–280)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 261 | API contract consistency | ➖ | N/A (no REST API; CLI/Streamlit only) |
| 262 | Input schema consistency | ✅ | `scan(value, type, sender)` uniform |
| 263 | Output schema consistency | ✅ | `RiskResult.as_dict()` stable |
| 264 | API versioning | ⬜ | U-36 (no API to version) |
| 265 | API authentication | ➖ | N/A (U-36) |
| 266 | API authorisation | ➖ | N/A |
| 267 | API timeout handling | ➖ | N/A |
| 268 | API exception handling | ✅ | Exception boundaries → UNVERIFIED (for CLI/UI paths) |
| 269 | DB schema validation | 🟡 | Healthcheck verifies tables; no JSON-schema for payloads |
| 270 | Migration safety | 🔴 | No migrations (GAP-013) |
| 271 | Transaction integrity | ✅ | Context-manager commit/rollback; staging-then-swap update |
| 272 | Concurrent DB access | 🟡 | WAL + timeouts; no concurrency test (GAP-037) |
| 273 | WAL configuration | ✅ | `PRAGMA journal_mode=WAL` on connect |
| 274 | Backup reliability | 🟡 | Backup/restore scripts + integrity check; scheduling/execution evidence absent |
| 275 | Restore validation | 🟡 | Integrity + table-count checks (good); execution evidence absent |
| 276 | Retention automation | 🔴 | Manual only (GAP-024) |
| 277 | Integration test coverage | 🟡 | Phase-4/5 integration tests exist; DB-populated paths untested on clean clone |
| 278 | Client compatibility | 🟡 | CLI + Streamlit tested (`test_streamlit_app.py`); no API clients |
| 279 | Service health checks | 🟡 | `healthcheck.py` structural; no canary (GAP-033) |
| 280 | Sidecar completeness | 🟡 | Scripts exist for backup/prune/monitor/rollback; update gates rigid (GAP-015) |

## K. Infrastructure & operations (281–300)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 281 | Clean-install reproducibility | 🔴 | Missing binaries (GAP-001) + unpinned deps (GAP-007) |
| 282 | Windows compatibility | 🟡 | CI covers windows-latest (good); acceptance execution evidence absent (GAP-035) |
| 283 | Linux compatibility | ✅ | CI ubuntu-latest |
| 284 | Offline operation | ✅ | Scanning fully offline (strong, core mission) |
| 285 | Dependency installation | 🟡 | `pip install -r requirements.txt` documented; heavy/optional split missing (GAP-036) |
| 286 | Environment validation | 🟡 | `status` command; no pre-flight dependency check script |
| 287 | Configuration validation | 🟡 | Settings dataclass; no range validation (e.g. negative timeout) |
| 288 | Startup health checks | 🟡 | `status`; Streamlit shows status tab |
| 289 | Shutdown handling | ➖ | N/A (short-lived CLI; Streamlit managed) |
| 290 | Process recovery | ➖ | N/A (no daemon) |
| 291 | Memory leak monitoring | 🔴 | None |
| 292 | CPU monitoring | 🔴 | None |
| 293 | Disk-space monitoring | 🔴 | None (DB/feed growth unbounded) |
| 294 | Application logging | ✅ | Structured module loggers; level via env |
| 295 | Security monitoring | 🔴 | None (no auth events to monitor; file-integrity unmonitored) |
| 296 | Model monitoring | 🔴 | Counts only (GAP-017) |
| 297 | Threat-intel updates | 🟡 | Pull pipeline exists; rigid gates (GAP-015); staleness unwarned |
| 298 | Update integrity | 🟡 | Staging-then-swap + validation (strong design); minimum-row brittleness (GAP-015) |
| 299 | Backup & DR | 🟡 | Scripts + runbook; untested on host; RTO/RPO undefined |
| 300 | Incident response readiness | 🔴 | No IR plan (SGAP-17); user-reporting guidance present (good) |

## L. Testing, CI/CD & production governance (301–325)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 301 | Unit test coverage | 🟡 | 40 test files; detectors/features/validators covered; no coverage gate/% report |
| 302 | Integration test coverage | 🟡 | Phase-4/5/7 integration tests; DB/model-present paths conditional |
| 303 | E2E test coverage | 🟡 | `test_streamlit_app.py`, verdict-consistency, user-reported cases; no seeded-DB E2E on clean clone |
| 304 | Regression test coverage | ✅ | Extensive regression tests (message/URL/domain/imported-rules/training-splits) |
| 305 | Model evaluation tests | 🟡 | Metrics validation tests; no frozen-real-set eval |
| 306 | Dataset validation tests | ✅ | `audit_datasets.py` + validation-template audits |
| 307 | Security tests | 🟡 | `test_phase7_security_backup.py`; deserialisation/zip-bomb/ReDoS untested |
| 308 | Performance tests | 🔴 | None (no latency/memory/cold-start asserts) |
| 309 | Load tests | 🔴 | None |
| 310 | Stress tests | 🔴 | None |
| 311 | Adversarial tests | 🔴 | None (see ADVERSARIAL_TEST_REPORT for plan) |
| 312 | Multilingual tests | 🟡 | `test_messages.py` covers en/hi/mr synthetic; Hinglish thin; no real |
| 313 | FP regression tests | ✅ | Hard negatives + legitimate-guard tests (strong) |
| 314 | FP…/FN regression | ✅ | User-reported + pattern tests (strong for synthetic scope) |
| 315 | CI duplication | 🔴 | GAP-012 |
| 316 | CI reproducibility | 🟡 | Pinned Python versions, unpinned deps (GAP-007) |
| 317 | Training workflow completeness | 🟡 | `train-models.yml` collect→clean→audit→train→update→test (good); category task option missing from choices (all/message/url/brand — no category!) |
| 318 | Artifact publishing | 🔴 | Workflow uploads to ephemeral artifacts (14-day); no release publishing/signing |
| 319 | Artifact verification | 🔴 | No signature/hash-pinned release (GAP-008) |
| 320 | Release versioning | 🔴 | Date strings, no semver/changelog (GAP-038) |
| 321 | Rollback strategy | 🟡 | `rollback_model_release.py` + snapshots (good); execution evidence absent |
| 322 | Deployment validation | 🔴 | No deployment gate; `RELEASE_READINESS.md` honestly says not ready |
| 323 | Documentation accuracy | ✅ | Docs unusually honest about limitations (strong) |
| 324 | Operator instructions | 🟡 | Runbook exists; needs consolidation + acceptance evidence (I-19) |
| 325 | Production readiness evidence | 🔴 | Correctly absent; gate unfulfilled (GAP-001/002/003) |

**Note on #317:** `train-models.yml` workflow_dispatch choices list `all/message/url/brand` — `category` cannot be selected manually (bug/omission; `main.py train --task` does support `category`). Filed as GAP-039 below.

## M. Usability & decision support (326–340)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 326 | Verdict clarity | 🟡 | 4 verdicts + colours + explanation; 7-way needed (GAP-009) |
| 327 | Evidence explanation | ✅ | Per-group explanation + matched table (strong) |
| 328 | User warning quality | ✅ | Action-oriented, 1930/cybercrime.gov.in, no-OTP guidance (strong) |
| 329 | False-alarm communication | 🟡 | SAFE-with-weak-signals softer text (good); no FP feedback channel (I-08) |
| 330 | Unknown-result communication | ✅ | "Not a certificate of safety" consistently (strong) |
| 331 | Accessibility | 🔴 | No a11y audit (SGAP-16) |
| 332 | Language accessibility | 🔴 | UI English-only; localized_hint exists in rules (unused in UI) |
| 333 | Scanning speed | 🟡 | No SLO; training records inference ms; perceived speed untested |
| 334 | Batch-scan usability | 🔴 | No progress/streaming (GAP-010) |
| 335 | Error-message clarity | ✅ | Friendly validation errors; type-only failure messages (good balance) |
| 336 | User privacy controls | 🟡 | UI disables logging (good); no in-UI retention/delete control |
| 337 | Human escalation workflow | ⬜ | I-06 |
| 338 | Reporting guidance | ✅ | 1930 + cybercrime.gov.in in every action (strong) |
| 339 | Incident evidence export | ⬜ | I-07 |
| 340 | User feedback quality | 🔴 | No feedback channel (I-08) |

## Extra dimensions (341–352, discovered during audit)

| # | Dimension | Status | Evidence / notes |
|---|---|---|---|
| 341 | Train-workflow category option | 🔴 | GAP-039: `train-models.yml` choices omit `category` |
| 342 | Zip-bomb / decompression guard | 🔴 | Collect/update extract ZIP members unbounded (see SECURITY_AUDIT) |
| 343 | Staging-DB temp hygiene | 🟡 | `STAGING` in tempdir; unlinked at start, left after success (GAP: minor) |
| 344 | Brand-alias coverage | 🔴 | Most brand records lack `aliases` (I-16); alias-lookalike rule under-triggers |
| 345 | Lure-lexicon quality | 🟡 | Duplicates (`inaam`×4) + questionable entries (I-17) |
| 346 | Indicator-library depth | 🟡 | 16 indicators for 20 categories (I-18) |
| 347 | Docs consolidation | 🟡 | 22 docs + 14 reports overlap (I-19) |
| 348 | Changelog/ADR practice | 🔴 | None (I-20/I-21; GAP-038) |
| 349 | Tranco load strategy | 🔴 | Full 1M in-memory (SGAP-05; I-22) |
| 350 | Batch stdout PII | 🟡 | `value[:120]` echo (SGAP-10) |
| 351 | PhishTank time parsing | 🟡 | String min/max on timestamps (SGAP-14) |
| 352 | `tldextract` snapshot staleness | 🟡 | Bundled, never refreshed (SGAP-09) |

## GAP-039 (additional confirmed gap found via matrix)

**GAP-039 (P3, CONFIRMED) — Train workflow omits `category` from manual task choices.** File: `.github/workflows/train-models.yml` inputs.task options `[all, message, url, brand]`; `scripts/train_models.py` + `main.py train --task` support `category`. Impact: manual category-only training impossible via UI. Fix: add `category` to options. Test: workflow YAML assertion. Complexity: trivial. Dependencies: none.

---
*Matrix complete: 352/352 dimensions assessed, 0 unassessed.*
