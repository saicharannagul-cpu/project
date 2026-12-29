# Key ceremony: release signing keys (Phase 2, GAP-008)

Version: 1.0 (2026-12-29). This document governs the Ed25519 keys that sign
Digital Kavach release artifacts (model binaries, the knowledge-base
manifest, the threshold set). It is a living procedure: any ceremony
(generation, rotation, revocation, incident) appends a dated row to the
ceremony log at the end.

## 1. What is signed, and why

Every release artifact carries a detached `.sig` sidecar:

| Artifact | Sidecar | Sealed by |
|---|---|---|
| `models/saved/*.joblib` | `*.joblib.sig` | `scripts/sign_release.py` |
| `knowledge_base/kb_manifest.json` | `kb_manifest.json.sig` | `sign_release.py --kb-only` (rebuilds hashes, then signs) |
| `config/thresholds.json` | `thresholds.json.sig` | `scripts/sign_release.py` |
| release archives (`models/releases/<id>/`) | embedded `signatures` + `signer_id` in `manifest.json` | `scripts/archive_model_release.py --key-id` |

Verification points:

- `python scripts/verify_release.py --strict` — release gate, also enforced
  by CI on the committed KB + thresholds (models/ has no binaries in clean
  clones).
- `models.prediction.load_model(..., require_signature=True)` and
  `DK_REQUIRE_SIGNATURES=1` — strict runtime refusal of unsigned artifacts.
- `models.release_manager.restore_model_release(..., require_signatures=True)`
  — rollback verifies signatures *before* snapshotting or staging.
- `knowledge_base.verify_kb()` — manifest hashes + signature; the threat
  index checks on load (warns by default, refuses under
  `DK_REQUIRE_SIGNATURES=1`).

A present-but-bad signature **always** refuses, in every mode. Only a
*missing* sidecar distinguishes strict (refuse) from default (warn).

## 2. Roles

- **Release manager** — runs the signing commands, owns the release checklist.
- **Key custodian** (ideally a second person) — holds the seed backup,
  witnesses ceremonies, approves rotation/revocation.
- **Auditor** — verifies the ceremony log against `trusted_keys/` and the
  signatures on a release (read-only; never handles seeds).

Single-maintainer projects combine release manager + custodian; the log below
still records every event.

## 3. Key generation ceremony

Perform on an **offline machine** (no network, verified clean OS install),
witnessed by the custodian.

1. Generate the keypair (seed never leaves this machine's memory except into
   the encrypted backup in step 2):
   ```bash
   python -c "
   from models.signing import generate_keypair
   import hashlib
   seed, pub = generate_keypair()
   open('/mnt/encrypted-usb/dk-release-02.seed', 'wb').write(seed)
   print('pub:', pub.hex())
   print('fingerprint sha256(pub):', hashlib.sha256(pub).hexdigest())
   "
   chmod 600 /mnt/encrypted-usb/dk-release-02.seed
   ```
2. Copy the `.seed` file to **two** encrypted offline media (USB + paper/QR
   in a safe, or two hardware tokens). Verify both copies byte-for-byte, then
   delete every other trace (shell history, temp files).
3. On the online workstation, register the **public** half only:
   ```bash
   python -c "
   from models.signing import write_public_key
   write_public_key('trusted_keys/dk-release-02.pub', key_id='dk-release-02',
                    public_key=bytes.fromhex('<pub from step 1>'),
                    owner='Digital Kavach release ceremony', created='YYYY-MM-DD')
   "
   ```
   The custodian independently confirms the fingerprint matches step 1 before
   the `.pub` is committed.
4. Record the ceremony in the log (§8) with fingerprints (never seeds).
5. Sign the release artifacts (`scripts/sign_release.py --key-id
   dk-release-02` with `DK_SIGNING_KEY` set from the offline medium) and run
   `scripts/verify_release.py --strict --require-models`.

Private seeds must **never** be committed, emailed, pasted into chat, or
stored on the online workstation beyond the signing command's lifetime.
`DK_SIGNING_KEY` (hex) is the only supported hand-off; prefer `--key-file`
over `--key-hex` (arguments are visible in process listings).

## 4. Storage

- Seeds: offline encrypted media, mode `0600`, two geographically separate
  copies. Hardware tokens (YubiKey/OpenPGP) preferred when available; the raw
  32-byte seed format imports into standard tooling.
- Public keys: `trusted_keys/*.pub` in this repository (safe to commit; they
  contain no secret material and are covered by the secret-scan CI job as a
  canary — a `.seed` or PEM block committed by accident must trip review).
- CI signing secret: `DK_SIGNING_KEY` (+ `DK_SIGNING_KEY_ID`) as GitHub
  Actions secrets, used only by the train workflow's sign step. Prefer
  signing tagged releases from the offline machine over CI-held keys.

## 5. Rotation

- **Scheduled**: every 12 months, or with every major release — whichever is
  sooner.
- **On demand**: custodian change, suspected exposure, algorithm migration.

Procedure:

1. Generate the successor key (§3); both keys are `active` during transition.
2. Re-sign **all** artifacts with the new key (`sign_release.py` signs
   models + KB + thresholds in one run).
3. Run `verify_release.py --strict --require-models`; archive + restore a
   release with `--require-signatures` as a rollback drill.
4. Mark the old key `"status": "revoked"` in its `.pub` record (revoked keys
   never verify). Commit the `.pub` changes.
5. Log the rotation (§8). Destroy the old seed copies per §7 only after the
   retention window for the last release signed by it has passed.

## 6. Revocation

To revoke without a successor ready (key lost with no backup): mark the `.pub`
`"status": "revoked"`, commit, and treat every artifact signed solely by that
key as untrusted until re-signed under an active key. `load_trusted_keys`
skips non-`active` records, so verification fails closed automatically.

## 7. Incident handling (suspected compromise)

1. **Contain**: revoke the key (§6) immediately; do not wait for confirmation.
2. **Assess**: list every artifact/sidecar naming the key id
   (`grep -r <key-id> --include=*.sig`); assume artifacts signed after the
   earliest possible exposure are hostile.
3. **Recover**: fresh ceremony (§3) on a clean offline machine, re-sign from
   known-good sources (rebuild models/KB from versioned inputs; never
   re-sign a suspect binary in place).
4. **Verify**: `verify_release.py --strict --require-models` plus a rollback
   drill; auditor countersigns the log.
5. **Disclose**: record impact + timeline in the log; notify downstream
   operators of affected releases.

Seed destruction: `shred -u` (HDD) or cryptographic erase (SSD/token);
deletion alone is not erasure on flash media — note the method in the log.

## 8. Ceremony log

| Date | Event | Key id | Fingerprint sha256(pub) | Operator | Notes |
|---|---|---|---|---|---|
| 2026-12-29 | **bootstrap generation** | `dk-release-01` | `43d663d80f2bcad4f7e4e15bd6ea068c5bea5e80509626f341c92ec394f290db` | Phase 2 build session | Seed generated in process memory, used once to seal KB `1.0.0` + thresholds `thresholds-v1-29.9-70.0`, then destroyed without ever touching disk. No backup exists by design: this key can verify the Phase 2 baseline forever but can never sign again. |
| 2026-12-29 | sealed | `dk-release-01` | (as above) | Phase 2 build session | `kb_manifest.json` (5 files) + `thresholds.json` signed; `verify_release.py --strict` green. |

### Sign-off

- [x] Bootstrap record above is accurate: seed destroyed, no copies exist,
      baseline signatures verify (`verify_release.py --strict`, CI gate).
      Recorded by the Phase 2 build session, 2026-12-29.
- [ ] **Production approval**: a human maintainer has run a real §3 ceremony,
      rotated `dk-release-01` → a production key, and re-signed current
      artifacts. (Required before any production release; the bootstrap key
      must not sign production artifacts.)

## 9. Backend note

`models/signing.py` is a stdlib-only RFC 8032 implementation so verification
works on the bare runtime. Keys and signatures are standard raw Ed25519
(32-byte pubkey, 64-byte signature) and interoperate with audited libraries
(`cryptography`, age, hardware tokens); the implementation is pinned by the
KAT corpus cross-check described in `tests/test_phase2_signing.py`.
Deployments that must use a FIPS/audited backend can swap the signing calls
without changing any on-disk format.
