# DIGITAL KAVACH — MULTILINGUAL AUDIT (en / hi / mr / hi-en)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29

## 1. What exists (verified)

- **KB patterns:** all 20 list `language: [en, hi, mr]` with 3 synthetic examples each (en+hi+mr) — e.g. IN-BANK-001.
- **Indicators:** `any_of` phrases include Devanagari Hindi + Marathi + Hinglish fragments (e.g. `otp batao`, `account block ho jayega`).
- **Guards:** `LEGITIMATE_GUARDS` covers en+hi+mr (~30 phrases); `NEGATION_MARKERS` covers en+hi+mr fragments.
- **Rules:** imported-rule `localized_hint` en/hi/mr; deterministic rules include Devanagari alternatives (यूपीआई, ओटीपी, पार्सल…).
- **Training:** `test_by_language` / `holdout_by_language` reporting implemented (good); `KnowledgeBaseTextFeatures` language-agnostic.
- **Lure lexicon:** domain lures include transliterated tokens (inaam, muft, uphaar…) — quality issues (duplicates, `lavkar`).

## 2. Gaps (evidence)

| # | Gap | Severity | Evidence |
|---|---|---|---|
| ML-1 | Zero real hi/mr/hi-en rows; all synthetic | P0 | GAP-002/003; metadata warning |
| ML-2 | Hinglish ~8 holdout rows; training Hinglish near-zero | P1 | holdout CSV; README "especially small" |
| ML-3 | No per-language thresholds/calibration | P2 | GAP-032; shared weights/cutoffs |
| ML-4 | 7+ major Indian languages absent (ta/te/bn/kn/ml/gu/pa) | P2 | taxonomy/KB en-hi-mr only; acceptable scope but document |
| ML-5 | Romanised Marathi (Latin-script mr) untested | P2 | no mr-Latn cases |
| ML-6 | Code-switching (intra-sentence) robustness untested | P2 | indicators match substrings; clause-negation window may break across scripts |
| ML-7 | NFKC normalisation good; but zero-width stripped only in imported-rule path, not main indicator path | P3 | `normalize_rule_text` strips ZW; `normalize_message` does not |
| ML-8 | UI English-only; `localized_hint` never surfaced | P3 | app.py has no locale switch |
| ML-9 | Marathi vs Hindi lexical overlap (e.g. shared Devanagari words) may confuse per-language eval | P3 | needs confusion-matrix by language |
| ML-10 | Transliteration variance (upi/yupi, otp/otip) uncovered | P3 | no fuzzy/translit normaliser |

## 3. Spot-checks (static; execution needs deps)

- Clause-negation window (45 chars, separators incl. `।`, `और`, `and`) correctly handles "do not share OTP" vs "do not tell anyone, and transfer deposit" — good design, needs multilingual tests.
- `extract_message_urls` is script-agnostic (good); Devanagari-adjacent URLs (no whitespace) may under-extract — needs test.
- Brand detection is Latin-only (correct for domains); brand *mentions* in Devanagari (एसबीआई) are not matched to Latin aliases — needs alias expansion (I-16).

## 4. Recommendations

1. Real corpora per language with minimums (e.g. ≥300 test rows each for hi/mr/hi-en) before any per-language claim (GAP-003).
2. Unify zero-width stripping into `normalize_message` (one-line, low-risk).
3. Add mr-Latn + code-switch + transliteration test files (synthetic-labelled now, real later).
4. Surface `localized_hint[lang]` in UI/CLI (`--lang hi|mr`) — small UX win.
5. Per-language threshold analysis once corpora exist (GAP-032).
6. Document out-of-scope languages explicitly (avoid over-claiming "multilingual").

---
*Analysis document; no code modified.*
