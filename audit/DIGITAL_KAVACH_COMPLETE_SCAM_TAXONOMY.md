# DIGITAL KAVACH — COMPLETE SCAM TAXONOMY

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29
**Sources:** `knowledge_base/scam_taxonomy.json` (v1.0, 20 categories), `knowledge_base/indian_scam_patterns.json` (20 patterns, 16 indicators, 594 imported rules), detectors, I4C advisory reference (2025-03-06 digital arrest).

## 1. Current taxonomy (as committed)

| # | Category ID | Pattern ID | Risk | Detectors | Example origin |
|---|---|---|---|---|---|
| 1 | banking_fraud | IN-BANK-001 | high | pattern + bank convergence + brand engine | synthetic |
| 2 | upi_fraud | IN-UPI-001 | high | pattern + UPI rules + upi_uri parser | synthetic |
| 3 | qr_code_fraud | IN-QR-001 | high | pattern + upi_uri parser | synthetic |
| 4 | whatsapp_fraud | IN-WA-001 | high | pattern | synthetic |
| 5 | sms_phishing | IN-SMS-001 | high | pattern + embedded-URL analysis | synthetic |
| 6 | fake_kyc | IN-KYC-001 | high/critical | pattern + kyc_block rule + behavioural convergence | synthetic |
| 7 | digital_arrest | IN-DA-001 | critical | pattern + threat_legal | verified_advisory_behaviour |
| 8 | fake_job_offer | IN-JOB-001 | high | pattern | synthetic |
| 9 | investment_fraud | IN-INV-001 | high | pattern | synthetic |
| 10 | loan_fraud | IN-LOAN-001 | high | pattern | synthetic |
| 11 | courier_scam | IN-COURIER-001 | medium/high | pattern + delivery rule | synthetic |
| 12 | government_impersonation | IN-GOV-001 | high | pattern + fake-gov domain (w80) | synthetic |
| 13 | fake_customer_care | IN-CC-001 | high | pattern + remote_access group | synthetic |
| 14 | social_media_impersonation | IN-SOC-001 | medium | pattern | synthetic |
| 15 | electricity_bill_scam | IN-ELEC-001 | high | pattern | synthetic |
| 16 | sim_card_scam | IN-SIM-001 | high | pattern | synthetic |
| 17 | insurance_scam | IN-INS-001 | medium | pattern | synthetic |
| 18 | scholarship_fraud | IN-EDU-001 | medium | pattern | synthetic |
| 19 | ecommerce_fraud | IN-ECOM-001 | medium | pattern | synthetic |
| 20 | deepfake_ai_impersonation | IN-AI-001 | critical | pattern (text description only) | synthetic |

**Indicator library (16):** pressure_deadline, threat_legal, credential_request + 13 more (payment, link, verification, impersonation, remote_access, etc. — see `indian_scam_patterns.json`).
**Imported rules:** 594 across 10 families (regex, keyword_proximity, url_domain_rule, upi_rule, structure_rule) — all `unverified_rule`, capped at 20 pts total.

## 2. Coverage assessment vs master-prompt §4A (50 categories)

- **Covered with dedicated pattern (20):** banking, KYC, loan, UPI-collect, QR, digital arrest, gov impersonation, electricity, SIM, investment, job/WFH, courier, customer-care, WhatsApp, social-media, insurance, education, e-commerce, SMS-phishing, deepfake-text.
- **Covered indirectly via indicators/rules (14):** credit/debit card (credential_request), refund tricks (payment+lure), police/court threats (threat_legal), RTO/challan (narrow regression rule), Aadhaar/PAN (fake_kyc), crypto/Ponzi/task scams (investment/job), parcel-customs (courier+threat_legal), lottery/prize (lure tokens), advance-fee (payment+job), international phishing (feeds+URL detector), credential-surface (URL features).
- **Gap — no dedicated pattern (10):** romance scams, sextortion/blackmail, family-emergency impersonation, CEO/BEC, charity/donation fraud, travel/ticket fraud, rental/property fraud, OAuth/device-code phishing specifics, session-theft specifics, fake payment screenshots (needs image pipeline).
- **Gap — capability absent (6):** AI voice-clone *detection* (pattern text only), deepfake video *detection*, APK/attachment malware, transaction anomaly, phone-number intel, campaign correlation.

## 3. Recommended taxonomy v2.0 (additive, 30 categories)

Add: `romance_fraud`, `sextortion_blackmail`, `family_emergency_impersonation`, `bec_ceo_fraud`, `charity_fraud`, `travel_ticket_fraud`, `rental_property_fraud`, `oauth_devicecode_phishing`, `credential_theft_session`, `fake_payment_screenshot` (pending image adapter). Each new category requires: pattern record with multi-group conditions (never single-keyword), en/hi/mr synthetic starter examples clearly labelled, hard negatives, and a real-example acquisition plan. Do NOT auto-generate thousands of keyword rules from advisories (registry already warns against this).

## 4. Per-category detector mapping (target)

| New category | Primary detector | Needs |
|---|---|---|
| romance_fraud | message pattern (grooming+money-request convergence) | new indicators: affection-grooming, gift-fee, video-call-refusal |
| sextortion | message pattern (threat+payment+secrecy) | new indicators |
| family_emergency | message pattern (impersonation+urgency+payment) | voice-note adapter later |
| BEC | email adapter + pattern | U-01 email pipeline first |
| charity | message pattern | seasonal-event context |
| travel/rental | message pattern | listing/advance-payment indicators |
| oauth_devicecode | message pattern (code+urgency) | authenticator-flow knowledge |
| credential_theft_session | URL + message | cookie/session lures |
| fake_payment_screenshot | image adapter | U-04/U-05 pipeline first |

## 5. Test-case opportunities (each needs ID/provenance/category/language/input/expected/evidence/model/rationale — see REAL_WORLD_TEST_SUITE.md)

At least 3 cases per existing category (60) + 2 per new category (20) + 20 hard negatives + 20 adversarial = 120-case floor for the benchmark suite.

---
*No taxonomy files modified; this is a recommendation document.*
