# DIGITAL KAVACH — INDIAN CYBERCRIME RESEARCH (2020-01-01 → 2026-12-29)

**Method note:** This sandbox has no browsing capability beyond the repo and no project deps installed; live portal verification (cybercrime.gov.in, CERT-In) was not re-executed in this audit. The repo's own 2026-12-14 research pass honestly records portal non-response from its environment. **No statistics are invented here.** Figures below are either repo-cited or explicitly marked as requiring verification. Never combine incompatible statistics (incidents vs complaints vs FIRs vs amounts vs prevented amounts).

## 1. Authoritative source map

| Source | What it publishes | Machine-readable? | Access constraints | Relevance to Kavach |
|---|---|---|---|---|
| MHA / I4C / NCRP (cybercrime.gov.in) | Advisories, Daily Digest, reporting portal; helpline 1930 | Advisories HTML/PDF; NO public complaint API; no private-record access | Public advisories only | Modus-operandi behaviour (digital arrest 4-stage: impersonation→intimidation→confinement→extortion, advisory TAU-ADV-003, 2025-03-06, repo-cited) |
| CERT-In | Vulnerability notes, advisories | JS-driven HTML; PDFs | Public; no bulk scraping | Technical context, not scam corpora |
| RBI | Fraud-awareness, enforcement, annual reports | PDFs | Public | Banking-fraud taxonomy alignment; customer-liability context |
| NPCI | UPI procedure, circulars | HTML/PDF | Public | UPI collect-request mechanics (receive≠approve-collect) |
| Parliamentary records | Questions/answers on cybercrime stats | PDFs | Public | Official counts (must cite reporting period + category exactly) |
| CyberDost (I4C awareness) | Awareness posts | Social; API needs creds | Platform terms | Example themes, not verified records |
| Reputable threat-intel orgs / peer review | PhiUSIIL paper (Prasad & Chandra, Computers & Security 2023, DOI in registry), LegitPhish Data-in-Brief 2025 | Papers + datasets | Per-licence | Benchmark datasets (see DATASET report) |

## 2. Repo-verified intelligence (evidence in tree)

- **Digital-arrest 4-stage pattern** (I4C advisory 2025-03-06): impersonation, intimidation, digital confinement, monetary extortion → KB pattern IN-DA-001 (`verified_advisory_behaviour`). Reliability: single advisory, narrative, no incident counts. Test opportunity: digital-arrest message variants (en/hi/mr) + video-call pretext.
- **Threat-feed semantics:** PhishTank community-verified online phish; URLhaus malware (not phish); OpenPhish automated unverified. Reliability limits documented in registry. Test opportunity: feed-lookup true-positives + absent-URL UNVERIFIED checks.
- **UPI mechanics:** collect-request approval moves money FROM approver; "approve to receive refund" is inversion fraud → deterministic rule. Test opportunity: UPI-URI param variations.

## 3. Scam-method catalogue (2020–2026, behaviour-level, for detector alignment)

Each entry: method → indicators → Kavach coverage → gap. (No prevalence claims without cited period figures.)

1. KYC-expiry + block threat + link + OTP — COVERED (pattern + deterministic rule).
2. UPI collect-to-receive-refund — COVERED (rules).
3. Fake QR "scan to receive" — PARTIAL (URI parse; no image decode).
4. Digital arrest video confinement — PARTIAL (text pattern; no audio/video).
5. E-challan/RTO fake-gov link — PARTIAL (narrow rule; needs broadening with real examples).
6. Electricity disconnection threat — COVERED (pattern).
7. Job/task/Telegram investment lures — PARTIAL (patterns shallow; longform ML conditional).
8. Fake customer-care + remote-access (AnyDesk/RustDesk) — PARTIAL (text indicators; no app intel).
9. SIM/e-SIM upgrade + SMS-forwarding — PARTIAL (pattern; no telco signals).
10. Loan-app upfront-fee + data-harvest — PARTIAL (pattern; no APK analysis).
11. Parcel/customs redelivery fee — COVERED (pattern + rule).
12. Aadhaar/PAN/EPFO/DigiLocker gov-impersonation — PARTIAL (fake-gov domain strong; message-side shallow).
13. Card-credential harvesting pages — PARTIAL (URL credential-surface; no page analysis offline).
14. Social/WhatsApp impersonation + emergency money — PARTIAL (patterns; no relationship graph).
15. Romance/pig-butchering long cons — GAP (no pattern; needs taxonomy v2).
16. Sextortion, BEC, charity, travel, rental — GAP (taxonomy v2).
17. OAuth/device-code + session theft — GAP (needs email+web adapters).
18. APK-delivered spyware (fake loan/KYC apps) — GAP (needs manifest adapter; never execute).
19. Voice-clone/deepfake impersonation — GAP (stage 3+; text pretext only today).

## 4. Statistics discipline (mandatory for any future claims)

- Separate: cybercrime incidents / financial-fraud complaints / FIRs / reported amounts / prevented-or-recovered amounts.
- Every figure needs: exact publication date, original source, reporting period, category definition, collection method, limitations.
- Do NOT invent current-year totals. Do NOT extrapolate the 14-row holdout to population rates.
- Recommended: maintain `audit/STATISTICS_REGISTER.md` (future) with one row per cited figure + link + retrieval date.

## 5. Test-case opportunities derived (link to REAL_WORLD_TEST_SUITE.md)

- T-DA-01..06: digital-arrest variants (language × channel × pretext).
- T-UPI-01..08: collect/QR/VPA-mismatch/amount-embedded.
- T-GOV-01..06: fake-gov domains + challan/subsidy text.
- T-JOB/INV-01..10: longform lures (en + Hinglish).
- N-LEGIT-01..20: hard negatives (real-style bank alerts, OTP warnings, statements).

---
*Research framework document; no live data collected in this audit.*
