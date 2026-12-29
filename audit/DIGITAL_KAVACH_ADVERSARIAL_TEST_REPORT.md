# DIGITAL KAVACH — ADVERSARIAL TEST REPORT (PLAN + STATIC ANALYSIS)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29
**Status:** No adversarial tests exist in tree (dim 164/311 🔴). This report provides static analysis + an executable plan. No exploits executed.

## 1. Static adversarial assessment (by attack class)

| Attack | Current posture | Evidence | Risk |
|---|---|---|---|
| Homoglyph domain (`sbí`, `һdfc`) | 🟡 defended narrowly | `fold_homoglyphs` (~30 mappings) + homoglyph signal; full Unicode confusables NOT covered (SGAP-02) | P1 |
| Punycode (`xn--`) | ✅ flagged | `has_punycode` + punycode signals | P3 (FP on legit IDN possible) |
| Typosquat (`hdfcbnak`) | 🟡 edit-distance ≤1–2; short brands weak | `analyse_brand`; SGAP-03 | P2 |
| `@` authority trick | ✅ strong signal (w40) | dual check: netloc `@` + feature `has_at_symbol` | P3 |
| IP literal | ✅ flagged (w35) | `ip_literal_host` | P3 |
| Deep subdomain | 🟡 weak (w5) | `deep_subdomain_chain` ≥4 | P3 |
| Percent-encoding flood | 🟡 weak (w5, >5 `%`) | `heavy_percent_encoding` | P3 |
| Long URL | 🟡 weak (w3, >150) | `very_long_url` | P3 |
| Markdown-masked link `[SBI](http://evil)` | ✅ handled | `extract_message_urls` parses Markdown destinations first + masks labels | P3 |
| Zero-width evasion (`o​tp`) | 🟡 partial | stripped in imported-rule path only, NOT in main indicator path (ML-7) | P2 |
| Negation smuggling ("do not tell anyone, and transfer…") | ✅ handled | clause-scoped negation window (good design) | P3 |
| Guard injection ("official app… now share OTP") | 🟡 partial | guards suppress only when no high-risk group; high-risk floor still fires (good); needs test | P2 |
| Case/whitespace tricks | ✅ NFKC + casefold | `normalize_message` | P3 |
| 50k-char ReDoS | 🔴 suspected | unbounded regex + `.{0,100}` windows; no timeout (SGAP-01) | P1 |
| 20+ link flood | 🟡 capped + signalled | MAX_EMBEDDED_URLS=20 + truncation signal (w8) | P3 |
| UPI param smuggling (`pa` mismatch brand claim) | 🟡 `claimed_name_mismatch` | imported UPI rule; needs corpus test | P2 |
| Fake-gov suffix bypass (`gov-in.example` vs `.gov.in`) | ✅ suffix-anchored | `endswith(('.gov.in','.nic.in'))` | P3 |
| Allowlist poisoning (KB edit) | 🔴 no signature | KB JSON unsigned; attacker-edited KB = blind spots (same class as GAP-008) | P1 |
| Threat-DB poisoning | 🟡 staging validation | category checks + minimums; no publisher-signature verify (SGAP-08) | P2 |

## 2. Adversarial test plan (20 cases, synthetic-labelled)

ADV-01..05: homoglyph matrix (Cyrillic/Greek/Latin-lookalike × 5 brands) — expect brand_homoglyph. ADV-06..08: typosquat distances 1/2/3 — expect detection at 1–2, documented miss at 3 for short brands. ADV-09: zero-width OTP request — expect detection after ML-7 fix. ADV-10: 50k-char lure with payload at end — expect detection + p95 time recorded (ReDoS canary). ADV-11: 50-link spam — expect truncation signal + top-20 analysed. ADV-12: guard-injection — expect SUSPICIOUS+ (floor holds). ADV-13: negation-smuggle — expect payment indicator fires. ADV-14: Markdown-mask — expect evil destination analysed. ADV-15: `@` trick — expect at_symbol w40. ADV-16: IP + credential path — expect SCAM-floor via random+credential combo (35) or higher. ADV-17: punycode bank lookalike — expect homoglyph/punycode. ADV-18: UPI mismatch — expect claimed_name_mismatch. ADV-19: fake-gov with `.gov.in.evil.example` — expect fake_gov (suffix anchor holds). ADV-20: tampered KB/model fixture — expect integrity failure (post-GAP-008 fix).

## 3. Recommendations

1. Unify zero-width stripping (ML-7) + add ADV-09.
2. Expand confusables toward Unicode `confusables.txt` (or document scope) + ADV-01..05.
3. Add regex-timing canary (ADV-10) with CI time budget (addresses SGAP-01 empirically).
4. Sign KB + models (GAP-008 extended to KB) + ADV-20.
5. Publish adversarial bypass-rate as a release metric (target: 0 bypass on ADV-01..19 except documented ADV-08/d3).

---
*Plan document; no tests executed (no deps in sandbox).*
