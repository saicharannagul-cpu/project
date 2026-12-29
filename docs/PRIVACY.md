# Privacy: retention, redaction, erasure, storage (Phase 2, P-01/02/04/05/06)

Version: 1.0 (2026-12-29). This is the operating policy for personal data in
Digital Kavach. Default posture: **collect nothing identifiable, keep little,
erase on request, encrypt at rest**.

## 1. What is (and is not) stored

| Data | Where | Policy |
|---|---|---|
| Raw scanned text / URLs / QR payloads | nowhere | **Never stored.** Scans are analysed in memory; only verdicts are logged. |
| `prediction_logs` rows | SQLite (`DK_DB_PATH`) | Verdict, score, confidence, **redacted** indicator JSON (§2), model/KB/snapshot versions, timestamp. No raw input. |
| `update_history` rows | SQLite | Feed-update bookkeeping (source, status, counts, hashes). No user data. |
| Threat-intel tables | SQLite | Public/curated indicators. No user data. |
| Batch input previews | stdout / JSONL | Redacted by default (`--no-redact` disables; never use with real PII). |
| Backups | `*.db` + `.manifest.json` | Same content as the live DB; same retention (§4). |
| Migration backups | `data/processed/migration_backups/` (git-ignored) | Pre-migration snapshots; prune with the same schedule. |

## 2. Redaction (`datasets/redaction.py`, stdlib-only)

Applied to batch previews and to indicator JSON **before** it is written to
`prediction_logs` (`Repository.log_prediction`). Covers English, Hindi,
Marathi and Hindi-English code-mixed text (Devanagari digits included):

phone numbers (+91 mobiles), emails, UPI VPAs, OTP/PIN/CVV/password values,
amounts (Rs/INR/₹/रु/रुपये/रुपए/रुपया), Aadhaar (12-digit) and PAN shapes.

Recall is favoured over precision: over-masked logs are a debugging cost,
leaked OTPs are a privacy incident. Units:
`tests/test_phase2_redaction.py`. Known limits (see roadmap): card-number
shapes and transliterated (Latin-script Hindi) keywords are future work —
treat unredacted Latin-script secrets as possible and keep retention short.

## 3. Retention policy (GAP-024)

- `prediction_logs`: **90 days** default (`--older-than-days`, range 1–3650).
- Backups and migration backups: same window as the data they contain; a
  backup does not extend retention — prune or re-take after erasure.
- `update_history` and threat tables: operational data, kept (no user data).

Preview, then apply:

```bash
python scripts/prune_prediction_logs.py --older-than-days 90        # preview count
python scripts/prune_prediction_logs.py --older-than-days 90 --apply --vacuum
```

### Scheduled pruning

cron (daily 03:15, system timezone, log to a file outside the repo):

```cron
15 3 * * * cd /opt/digital-kavach && /opt/digital-kavach/.venv/bin/python scripts/prune_prediction_logs.py --older-than-days 90 --apply --vacuum >> /var/log/digital-kavach/prune.log 2>&1
```

Windows Task Scheduler (daily; equivalent of the above):

```powershell
$action = New-ScheduledTaskAction -Execute 'C:\digital-kavach\.venv\Scripts\python.exe' `
  -Argument 'scripts/prune_prediction_logs.py --older-than-days 90 --apply --vacuum' `
  -WorkingDirectory 'C:\digital-kavach'
$trigger = New-ScheduledTaskTrigger -Daily -At '03:15'
Register-ScheduledTask -TaskName 'DigitalKavachPrune' -Action $action -Trigger $trigger `
  -User 'SYSTEM' -RunLevel Highest
```

Run pruning under the same OS user that owns the database (0600 files, §5).

## 4. Erasure on request (P-05)

1. Identify the row id(s) (never ask for, or store, the original input to do
   so — correlate by timestamp/verdict).
2. `python scripts/prune_prediction_logs.py --delete-id <id> --vacuum`
3. Delete or re-take any backups containing the row (backups are full copies).
4. Confirm: query the id, confirm absence; log the erasure (id + date, no
   content) for the request record.

`--vacuum` reclaims freed pages so the content is not left recoverable in
freelist pages. Caveat: on SSDs, wear-levelling and filesystem copies can
retain bytes outside the file — for strong erasure guarantees the volume
itself must be encrypted (§5) so destruction of key material destroys the
data.

## 5. File permissions and encryption (GAP-014)

- The application sets **0600** (owner-only) on POSIX for the database,
  WAL/SHM sidecars, backups, manifests and migration backups
  (`database.connection.ensure_secure_permissions`, best-effort with a
  warning on failure).
- Windows has no POSIX modes: restrict the data directory with NTFS ACLs to
  the service account + administrators, and rely on volume encryption.
- **At-rest encryption is a deployment control, not an application feature.**
  Keep `DK_DB_PATH` (default `data/processed/digital_kavach.db`) on an
  encrypted volume: BitLocker (Windows), LUKS/dm-crypt (Linux), FileVault
  (macOS). The 0600 control limits *who* can read the file; encryption
  limits what a stolen disk yields.

## 6. Backups (P-06)

- `scripts/backup_database.py --output <file>` writes a verified backup +
  `<file>.manifest.json` (SHA-256, byte count, table count); restores refuse
  on manifest mismatch (`scripts/restore_database.py`).
- Store backups encrypted (§5), with the same retention as live data (§3).
- Test restores periodically; an untested backup is not a backup.

## 7. Review

This policy is reviewed whenever data handling changes (new tables, new log
fields, new exports) and at each release. The Phase 2 exit gate requires:
redaction units green, retention/erasure drills passing, 0600 + manifest
tests passing, and this document countersigned with the key ceremony
(`docs/KEY_CEREMONY.md` §8).
