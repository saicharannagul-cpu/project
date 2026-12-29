# DIGITAL KAVACH — NEW MODEL JUSTIFICATION (FIRST-PRINCIPLES)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29
**Policy:** recommend independent models only where they add distinct, measurable capability. Distinguish MODEL (learned, needs training data + eval) vs ENGINE (deterministic rules) vs ADAPTER (evidence extraction) vs SERVICE (reputation lookup).

## Verdict summary

| Candidate | Decision | Rationale |
|---|---|---|
| UPI Fraud Model | **ADAPTER + ENGINE now; ML later** | Structured `upi://` grammar + small VPA space → rules + reputation beat ML on data efficiency today |
| Social Engineering Model | **ENGINE (keep current)** | Current pattern+convergence engine is the right abstraction; ML uplift unproven without dialogue data |
| Government Impersonation Model | **ENGINE (keep current)** | fake-gov suffix rule + IN-GOV-001 sufficient; separate ML adds correlation without new signal |
| Investment Fraud Model | **CONDITIONAL ML (stage 2)** | Distinct vocabulary + long-form lures; justified once ≥500 reviewed examples/category exist |
| Job Fraud Model | **CONDITIONAL ML (stage 2)** | Same as investment; could share a `longform_lure` head — recommend ONE combined `offer_fraud` model, not two |
| Phone Number Intelligence | **ADAPTER (normalise) + no scoring** | No lawful reputation source offline; scoring numbers without data = harmful stereotyping |
| Email Phishing Model | **ADAPTER now; ML stage 2** | Parser + auth checks first (deterministic value); ML after email corpus |
| QR Fraud Model | **ADAPTER (image decode) + existing rules** | QR fraud = UPI-URI + lure text; no new ML signal |
| APK Threat Model | **ADAPTER (manifest/static) stage 2** | Needs pemission/droppers corpus; high-risk scope — recommend manifest parser + blocklist, not ML initially |
| Attachment Threat Model | **ADAPTER (metadata) only** | Never execute; metadata + blocklist |
| Domain Anomaly Model | **REJECT (redundant)** | Deterministic brand+reputation+lure already covers; ML would re-learn same string features on weaker labels |
| Transaction Anomaly Model | **REJECT (no data)** | No transaction stream; cannot evaluate |
| Multilingual Specialist Model | **REFRAME: per-language thresholds, not new model** | One model + per-language calibration is more data-efficient than 4 models |
| Voice Fraud Model | **REJECT (stage 3+, needs audio)** | No audio pipeline, no corpus, no eval; revisit after transcription adapter + consent design |
| Deepfake Audio/Video Models | **REJECT (stage 3+)** | Same; also heavy compute vs offline-first mission |
| Malware Behaviour Model | **REJECT (out of scope)** | Dynamic analysis contradicts offline-safe design; URLhaus URL intel suffices |
| Credential Phishing Model | **REJECT (covered)** | URL credential-surface + message credential-request already; page-content ML needs fetching (offline conflict) |
| Impersonation Relationship Model | **ENGINE (graph-lite)** | Claim-vs-destination cross-check exists (`pattern_BRAND-LINK-001`); extend as rules, not ML |
| Emerging Scam Classification | **ENGINE (novelty heuristics) stage 2** | Unsupervised/clustering evaluation harness before any model claim |

**Net: 0 new ML models for stage 1; 1 combined conditional ML (`offer_fraud`: investment+job longform) for stage 2; 5 adapters; rest rejected/reframed.**

## Deep dive: the one conditional ML role

**`offer_fraud` (investment + job longform lure classifier)**
- Responsibility: classify longform English/Hinglish lure text (Telegram/WhatsApp forwards, fake portals) into {investment_lure, job_lure, other} as *descriptive* signal; never a verdict alone.
- Input schema: `{text: str ≤20k chars, lang_hint?: en|hi|mr|hi-en}`.
- Output schema: `{label, scores{3}, calibrated: bool, version}`.
- Training data: ≥500 reviewed examples per class + ≥500 hard negatives (legit job ads, legit broker research); human labels; PII-reviewed; frozen test ≥150/class.
- Model family: word+char TF-IDF + LogReg (same stack as message_model; simplest justified); transformers only if TF-IDF F1 gap >5 pts on frozen test.
- Inference: <50 ms CPU, <100 MB.
- Evaluation: per-class P/R/F1, FPR on legit-ads control ≤3%, Hinglish slice, temporal slice; ECE if calibrated.
- FP risks: legit gig-work ads, broker marketing; mitigation: high threshold + corroboration requirement + allowlist phrases.
- Failure: output `None` + uncertainty; aggregator unaffected.
- Why existing can't do it: message_model is binary short-text SMS-tuned; category_model is taxonomy-never-scores with unshipped data; longform lures need dedicated labels + negatives.

## Adapter specifications (stage 1, no ML)

1. **QR-image adapter:** input PNG/JPG bytes ≤5 MB → decode (pyzbar/OpenCV) → route string to existing scan; output includes `qr_decode {ok, count, payloads_hashed}`; never logs payload.
2. **Email adapter:** input `.eml`/headers → parse From/Reply-To/Return-Path, SPF/DKIM/DMARC headers (received, not verified — verification needs DNS; mark `auth_unverified_offline`), body→message path, URLs→URL path; header-spoof signals (Reply-To≠From).
3. **APK-manifest adapter:** input APK ≤50 MB → read AndroidManifest.xml (apktool-lib-free parser, e.g. `androguard` optional) → permissions/intents/activities; signals for SMS/Accessibility/overlay combos; NEVER install/execute; zip-bomb guards mandatory.
4. **Attachment-metadata adapter:** PDF/Office/images → metadata (author, producer, embedded URLs via existing extractor, macro presence flag for Office); no rendering of active content.
5. **Phone-number adapter:** normalise to E.164-ish (Indian 10-digit + 91), classify sender-type (shortcode/header/10-digit/international); NO reputation score; enrich `_sender_assessment` info only.

Each adapter: typed output, timeout, size cap, truncation signal, version string, unit + adversarial tests (malformed/oversized/malicious files).

## Rejected with prejudice (do not revisit without new data)

Domain-anomaly ML, transaction ML, voice/deepfake ML, malware-behaviour ML, credential-page ML — reasons above. Revisit only with: named dataset + licence + frozen eval + offline-feasible inference budget.

---
*Recommendation document; no code modified.*
