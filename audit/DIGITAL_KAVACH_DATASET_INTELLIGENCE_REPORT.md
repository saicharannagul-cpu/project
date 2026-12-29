# DIGITAL KAVACH — DATASET INTELLIGENCE REPORT

**Commit:** `f24729551b725a1d08dea854cd3a09c88cd2f6ed` | **Date:** 2026-12-29

## 1. Inventory (as committed + registry-declared)

| Dataset | Rows (declared/measured) | Labels | Licence | Provenance | Verdict |
|---|---|---|---|---|---|
| PhiUSIIL (UCI 967) | 235,795 (134,850 legit / 100,945 phish) | 1=legit,0=phish (source) → mapped to 1=phish internal | CC BY 4.0, attribution required | UCI static ZIP + DOI paper | ✅ metadata-verified; ⚠️ leakage documented (HTTPS/WWW artifacts excluded — good) |
| UCI SMS Spam | 5,574 (4,827 ham / 747 spam) | ham/spam | CC BY 4.0 | UCI static ZIP | ✅ metadata-verified; ⚠️ 2011 English, ~403 dups, not scam-specific |
| Tranco top-1M | 1,000,000 (list 2026-12-13) | NONE (popularity rank) | Mixed inputs (CC BY-NC, CC BY-SA); combined licence unstated | tranco-list.eu | 🟡 metadata-verified; 🔴 misused as benign labels (GAP-020) |
| PhishTank online-valid | hourly-varying | verified=yes+online=yes ⇒ phish | Cisco EULA pointer; FAQ commercial-OK w/o warranty; verify before redistribution | data.phishtank.com | 🟡 feed-verified per-run; community (not ground truth) |
| OpenPhish community | varying | automated phish, unverified | NON-COMMERCIAL ONLY | openphish.com/feed.txt | 🟡 opt-in disabled default (correct); unverified |
| URLhaus | none collected (410 keyless) | malware URLs (not phish) | abuse.ch ToU, non-profit fair-use; commercial may need paid Spamhaus; AI-training consent question | urlhaus.abuse.ch | ⚠️ disabled until key+licence confirmed (correct) |
| LegitPhish | 101,219 declared | 0=phish,1=legit | Open-access CC (exact file licence unverified) | Mendeley v2 + Data-in-Brief paper | ⚠️ metadata-verified, bulk download blocked (403) — NOT collected |
| I4C/NCRP advisories | n/a (narrative) | none | Govt publication, reuse unverified | cybercrime.gov.in | ⚠️ unverified from env; 2025-03-06 digital-arrest advisory cited |
| CERT-In | n/a | none | Govt, reuse unverified | cert-in.org.in | ⚠️ unverified listing |
| CyberDost | n/a | none | Platform terms | x.com/CyberDost | ⚠️ awareness, not records |
| KB indian_scam_patterns | 20 patterns / 16 indicators / 594 imported rules | pattern risk levels | project-authored + advisory-derived (attributed) | local JSON | 🟡 curated; synthetic examples; imported rules unverified |
| synthetic indian_scam_messages | 172 rows | scam/safe + lang + category | project synthetic | local CSV | 🔴 synthetic-only (GAP-002) |
| synthetic hard negatives | 60 rows | safe | project synthetic | local CSV | 🟡 small but valuable |
| synthetic holdout | 22 rows | scam/safe | project synthetic | local CSV | 🔴 tiny (GAP-002) |
| validation corpora | 0 rows (templates) | — | TBD with review | — | 🔴 empty (GAP-003) |

## 2. Quality findings

- **Leakage controls (strong):** domain-grouped splits, template-grouped splits, brand-family splits, conflict-label drops, overlap filters, Tranco 60/20/20 disjoint controls. Among the best-documented parts of the repo.
- **Label semantics (strong):** PhiUSIIL 0/1 flip explicitly tested (`test_phiusiil_label_mapping.py`, `test_training_score_mapping.py`, `test_prediction_class_semantics.py`).
- **Synthetic contamination (critical):** brand 100% synthetic positives; message Indian slice ~3% synthetic; holdout synthetic n=14–22. No real-world estimation possible.
- **Tranco misuse (major):** popularity ≠ safety; training on it as label-0 injects noise; the 97%-flag bare-homepage finding + suppression logic is a symptom.
- **Near-duplicates:** exact-dedup + grouping good; MinHash audit missing (SGAP-12).
- **Freshness:** threat feeds current per-run; training sets static (2011 SMS, 2024 PhiUSIIL, Dec-2026 Tranco snapshot); KB static 15 days at audit date.
- **Licensing (careful, incomplete):** registry is honest about unknowns; before any redistribution/commercial use: confirm Tranco combined-list terms, OpenPhish tier, URLhaus AI-training consent, I4C/CERT-In reuse, LegitPhish file licence.

## 3. Reproducibility

- Hashes recorded (collection + provenance manifests); seeds fixed (42); preprocessing versioned (`1.0.0`); feature schemas versioned. **Undermined by:** unpinned deps (GAP-007); missing binaries (GAP-001); schema drift (GAP-006); no DVC/data-versioning.

## 4. Recommendations (ordered)

1. Commission real validation corpora (GAP-003) — blocks all quantitative claims.
2. Build verified-benign URL set; demote Tranco to eval-only (GAP-020).
3. Curate real lookalike pairs for brand (GAP-005) or retire brand ML.
4. Pin deps + lockfile + SBOM (GAP-007).
5. Add MinHash near-dup audit + label-noise report to `audit_datasets.py`.
6. Licence-review sign-off checklist per source before release (template in validation approval).

---
*Analysis document; no data modified.*
