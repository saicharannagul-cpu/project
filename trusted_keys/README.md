# Trusted release keys

This directory holds **public** Ed25519 keys only (`*.pub`, JSON). They are
safe to commit and are required to verify release artifacts offline.

- Private seeds must **never** be committed, pasted into chat, or stored
  alongside this repository. The release seed lives only on the offline
  signing machine / hardware token described in `docs/KEY_CEREMONY.md`.
- To rotate: add the new `*.pub` as `active`, re-sign artifacts, then mark
  the old key `revoked` (revoked keys never verify).
- `gitleaks` scans this repository; a `*.pub` record contains no secret
  material and must not match secret rules.
