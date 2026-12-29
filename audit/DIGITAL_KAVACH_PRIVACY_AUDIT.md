# DIGITAL KAVACH — PRIVACY AUDIT (dims 246–260)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29

## 1. Data-flow map (verified)

| Data | Collected? | Stored? | Where | Notes |
|---|---|---|---|---|
| Raw scanned message/URL/QR | in-memory only | ❌ never | — | `PredictionLog` stores verdict/score/indicators/model_version only (`database/models.py`: "No raw user text is stored") |
| Signal descriptions (may quote amounts, UPI fragments, hostnames) | derived | ✅ | `prediction_logs.indicators_json` (≤8000 chars, ≤20 signals) | PII-adjacent; needs redaction review (P-01) |
| Sender string (CLI `--sender`) | in-memory | ❌ | — | not passed to `log_prediction` (good) |
| Batch inputs | stdout echo 120 chars | ❌ (ephemeral) | terminal/CI logs | SGAP-10 (P-02) |
| Threat feeds (public URLs) | ✅ | ✅ | `threat_indicators`, `phishing_urls`, `malware_urls` | public data; fine |
| Training corpora (incl. synthetic PII-like fixtures) | ✅ | ✅ files | `data/*` | synthetic; future real corpora need PII review (template covers) |
| Model artifacts | ✅ | ✅ files | `models/saved/` | may memorise training phrases (P-03) |
| Backups | ✅ | ✅ files | operator-chosen path | plaintext (GAP-014) |
| Telemetry | ❌ none | ❌ | — | excellent — no phone-home |

## 2. Findings

| ID | Title | Sev | Detail |
|---|---|---|---|
| P-01 | Indicator JSON may retain PII-adjacent excerpts | P2 | Descriptions like "fixed amount (250) embedded", hostnames, lure tokens; amounts + UPI `pa` truncated in-memory but descriptions persist. Fix: redaction pass (amounts→`<AMOUNT>`, VPA→`<VPA>`, phone→`<PHONE>`) before `log_prediction`. |
| P-02 | Batch stdout echoes input prefix | P3 | `value[:120]` to stdout; shell/CI retention. Fix: `--quiet`/`--redact` flag; default redact. |
| P-03 | Model memorisation unassessed | P3 | TF-IDF+LogReg low-risk but unmeasured; future transformer adoption raises risk. Fix: membership-inference spot-check before release with real data. |
| P-04 | No retention automation | P2 | GAP-024; manual prune only. Fix: documented default (e.g. 90d) + scheduled guidance. |
| P-05 | No per-record deletion API/UI | P3 | Single-user can delete DB file; no granular control. Fix: `--delete-before/--delete-id` + UI button (I). |
| P-06 | Backups plaintext + unpermissioned | P2 | GAP-014. Fix: 0600 perms + encryption guidance. |

## 3. Controls verified (positive)

- Minimisation exemplary for the class: no raw content, no sender, no telemetry, UI logging disabled.
- Consent model appropriate: single-user local tool; no third-party data sharing; optional feeds are pull-only public data.
- Future-corpus template correctly requires PII review + licence + sign-off.

## 4. Recommendations

1. Add `datasets/redaction.py` (phone/UPI/amount/OTP/ID patterns → tokens) applied at log + batch-echo boundaries; unit tests with hi/mr numerals.
2. Set DB/backup file mode 0600 on creation; document encrypted-volume guidance.
3. Publish retention policy (default 90 days, operator-overridable) + scheduled prune example (cron/Task Scheduler).
4. Record RoPA-style table (this doc §1) in `docs/PRIVACY.md` (future, owner-approved).

---
*Audit document; no code modified.*
