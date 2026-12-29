# DIGITAL KAVACH — SECURITY AUDIT (OWASP + SUPPLY CHAIN + APPSEC)

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29
**Method:** static review; no dynamic scan (no deps); no exploit executed.

## 1. Findings register

| ID | Title | Sev | Class | File | Status |
|---|---|---|---|---|---|
| SEC-01 | joblib/pickle RCE on untrusted model artifact | P1 | Deserialisation (CWE-502) | `models/prediction.py:58`, `scripts/evaluate_models.py:54,91` | CONFIRMED pattern (GAP-008/GAP-034) |
| SEC-02 | Release artifacts unsigned; sidecar hash self-referential | P1 | Integrity (CWE-353) | `models/*`, `models/release_manager.py` (hash-only manifest) | CONFIRMED (GAP-008) |
| SEC-03 | Unpinned deps, no lock/hash/SBOM | P1 | Supply chain (CWE-1104) | `requirements.txt` | CONFIRMED (GAP-007) |
| SEC-04 | ZIP extraction without bomb guard | P2 | DoS (CWE-409) | `scripts/collect_data.py` (zip read), `scripts/update_intelligence.py:ensure_raw_working_copies`, `scripts/clean_data.py:_extract` | CONFIRMED pattern — member size/count unbounded |
| SEC-05 | UI without auth/rate-limit | P1 | Access control | `app.py` | CONFIRMED (GAP-011) |
| SEC-06 | Batch unbounded (CPU/RAM DoS) | P1 | DoS (CWE-400) | `main.py:cmd_batch` | CONFIRMED (GAP-010) |
| SEC-07 | Suspected ReDoS on 50k inputs | P1 | DoS (CWE-1333) | `detection/message_detector.py` regexes | SUSPECTED (SGAP-01) — needs fuzz timing |
| SEC-08 | Dynamic SQL identifiers w/o allowlist | P2 | Injection hygiene (CWE-89 adj) | `database/repository.py:190`, `scripts/update_intelligence.py:145` | CONFIRMED pattern, no user path (GAP-016) |
| SEC-09 | Plaintext DB + backups | P2 | At-rest protection | `database/connection.py`, `scripts/backup_database.py` | CONFIRMED (GAP-014) |
| SEC-10 | Batch stdout echoes 120 chars PII | P3 | Info disclosure (CWE-532) | `main.py:cmd_batch` | SUSPECTED (SGAP-10) |
| SEC-11 | KB JSON unsigned (allowlist poisoning) | P1 | Integrity | `knowledge_base/*.json` | CONFIRMED (same class as SEC-02) |
| SEC-12 | Streamlit `unsafe_allow_html` CSS block | P3 | XSS adj | `app.py` style markdown | Static CSS only, no user data interpolated — ACCEPTABLE with note |

## 2. Controls verified (positive)

- Secrets: env-only, `.env` ignored, keys never logged; PhishTank URL redacted in reports (`<APP_KEY>`).
- Injection: all SQL values parameterised; model/release paths validated (regex + parent containment).
- Validation: strict scan-input type/length checks; per-detector exception boundaries returning UNVERIFIED without leaking internals.
- Privacy: no raw content in logs; UI disables prediction logging.
- Update safety: staging-then-swap with validation gates; previous DB preserved on failure.
- Offline scanning: no fetch/redirect/DNS — eliminates SSRF-to-detector class entirely.

## 3. OWASP mapping (relevant for local-first app)

- A01 Access Control: SEC-05 (UI) — fix with bind-local default + token gate.
- A03 Injection: SEC-08 (hygiene) — allowlist identifiers.
- A04 Insecure Design: SEC-06/07 (limits) — caps + timing tests.
- A06 Vulnerable Components: SEC-03 — pin + audit gate.
- A08 Integrity Failures: SEC-01/02/11 — signatures.
- A09 Logging Failures: SEC-10 — redaction flag.

## 4. Recommended security gates (CI + release)

1. `pip-audit` (or osv-scanner) on lockfile — block on HIGH/CRITICAL.
2. `bandit`/`semgrep` baseline on `detection/ database/ scripts/` — block on new HIGH.
3. Deserialisation tests (tampered/wrong-key/unsigned) once signatures land.
4. Zip-guard tests (oversized member rejected).
5. ReDoS timing canary (ADV-10) with budget.
6. `gitleaks` on history + PRs (no secrets found in audit; keep proving it).

---
*Audit document; no code modified; no exploits executed.*
