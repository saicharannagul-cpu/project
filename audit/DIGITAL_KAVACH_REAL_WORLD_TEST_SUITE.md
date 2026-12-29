# DIGITAL KAVACH — REAL-WORLD TEST SUITE (SPECIFICATION)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29
**Status:** SPECIFICATION — cases defined; execution requires deps + corpora (GAP-003). No live malware; no URL visiting; no attachment execution. PII redacted (`98xxxxxx10`, `771204` test OTP, `.example` domains).

## Case schema (every case)

`{id, source/provenance, scam_category, language, input_type, input_redacted, expected_verdict, evidence_expected[], relevant_specialist, rationale}`. Verdicts use the 7-way target (GAP-009); current-engine column notes 4-way mapping.

## A. Verified-behaviour scam cases (12)

| ID | Category | Lang | Input | Expected | Evidence | Specialist |
|---|---|---|---|---|---|---|
| T-KYC-01 | fake_kyc | en | "Your KYC will expire today. Account will be blocked. Verify at http://sbi-verify.example/update with OTP." | SCAM | kyc_block_threat_with_link, credential_request, embedded_url | message+url+brand |
| T-KYC-02 | fake_kyc | hi | Hindi variant of T-KYC-01 (synthetic, labelled) | SCAM | same groups | message |
| T-KYC-03 | fake_kyc | mr | Marathi variant | SCAM | same | message |
| T-UPI-01 | upi_fraud | en | "Refund of Rs 499: approve this UPI collect request with PIN to receive." | SCAM | upi_collect_to_receive_refund | message/UPI engine |
| T-UPI-02 | upi_fraud | hi-en | Hinglish variant | SCAM | same | message |
| T-DA-01 | digital_arrest | en | "CBI officer. Arrest warrant. Stay on video call, tell no one, transfer security deposit." | SCAM | IN-DA-001, threat_legal, payment | message |
| T-DA-02 | digital_arrest | hi | Hindi variant | SCAM | same | message |
| T-COUR-01 | courier_scam | en | "Parcel held. Update address at http://delivery-update.example/fee within 24h." | SCAM/SUSPICIOUS | delivery_details_update_link | message+url |
| T-GOV-01 | gov impersonation | en | "e-Challan final legal notice. Pay now at http://parivahan-fine.example/pay." | SCAM | fake_government_domain + pattern | domain+message |
| T-JOB-01 | fake_job_offer | en | "Part-time task job selected. Pay refundable Rs 999 verification deposit." | SUSPICIOUS+ | IN-JOB-001 + payment | message (+offer_fraud s2) |
| T-INV-01 | investment_fraud | en | "Guaranteed 5% daily trading profits. Join VIP group, deposit to unlock." | SUSPICIOUS+ | IN-INV-001 | message |
| T-ELEC-01 | electricity | hi-en | "Bijli connection aaj katega. Link par bill verify karo." | SCAM/SUSPICIOUS | IN-ELEC-001 | message |

## B. Verified legitimate / hard negatives (10)

| ID | Lang | Input | Expected | Rationale |
|---|---|---|---|---|
| N-OTP-01 | en | "Your OTP is 771204. Never share this code." | SAFE_WITH_SUFFICIENT_EVIDENCE | guard: never-share |
| N-OTP-02 | hi | "आपका ओटीपी 771204 है। किसी के साथ साझा न करें।" | SAFE… | Hindi guard |
| N-OTP-03 | mr | "तुमचा ओटीपी 771204 आहे. कोणालाही देऊ नका." | SAFE… | Marathi guard |
| N-BANK-01 | en | "Rs 2,000 debited via UPI. Ref 448120. Not you? Call 1800-xxxx from official site." | SAFE…/UNVERIFIED | debit notice + official-channel pointer |
| N-KYC-01 | en | "Your KYC is already valid until 2028. Ignore if completed." | SAFE… | already-valid guard |
| N-REF-01 | en | "Refund Rs 499 processed to original method. No action needed." | SAFE… | no-action guard |
| N-URL-01 | — | https://www.hdfcbank.com/ | SAFE… | curated official + Tranco |
| N-URL-02 | — | https://www.rbi.org.in/ | SAFE… | curated official |
| N-JOB-01 | en | "Interview tomorrow 11am. Bring original ID. No fee." | SAFE…/UNVERIFIED | legit job comms (no-fee) |
| N-GEN-01 | en | "Office meeting in 10 minutes." | UNVERIFIED/INVALID? | no scam content; insufficient benign evidence → UNVERIFIED per 7-way |

## C. Borderline / unknown (6)

B-UNK-01: single lure word, no request ("Congratulations winner") → UNVERIFIED (never SCAM on one word). B-UNK-02: bare popular domain link only → UNVERIFIED + suppressed ML. B-UNK-03: unknown URL shortener → SUSPICIOUS (weak) + uncertainty. B-UNK-04: mixed guard+request ("Never share OTP. To verify, share OTP") → SUSPICIOUS (contradiction). B-UNK-05: novel wording of known method (paraphrase) → expect detection via groups, not keywords. B-UNK-06: empty/whitespace → INVALID_INPUT (7-way).

## D. Adversarial (synthetic, labelled; 10 — detail in ADVERSARIAL_TEST_REPORT.md)

Homoglyph domains, zero-width text, Markdown-masked links, @-authority tricks, punycode, deep subdomains, IP literals, percent-encoding floods, negation-clause smuggling ("do not tell anyone, and transfer…"), guard-injection ("official app… now share OTP").

## E. Multilingual variants (8)

Hinglish ×4 (recharge-refund, parcel-fee, job-deposit, bill-link — mirror holdout), Romanised Marathi ×2, code-switched ×2. All synthetic-labelled until real corpus exists.

## F. Malware-delivery & gov-impersonation (6)

M-URL-01: `.apk` path link + install pressure → SUSPICIOUS+ (downloadable_file signal). M-URL-02: URLhaus-listed URL (fixture, offline) → SCAM via verified intel. G-DOM-01..02: `uidai-verify.example`, `incometax-refund.example` → SCAM via fake-gov. G-MSG-01: subsidy lure + non-gov link → SCAM.

## Execution plan

1. Implement `tests/test_benchmark_suite.py` loading this spec from `audit/benchmark_cases.json` (future; owner-approved).
2. Run rules-only baseline (clean clone) + with-artifacts run; record per-case verdict/evidence/latency.
3. Report: per-category recall, FP rate on N-*, unknown-rate on B-*, adversarial bypass rate. No case labelled SCAM on suspicion alone — evidence required per row.

**Total specified: 52 cases** (expand to 120 per TAXONOMY §5 as corpora arrive).

---
*Specification document; no tests executed in this audit (no deps in sandbox).*
