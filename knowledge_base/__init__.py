"""Knowledge-base versioning and tamper-evidence (Phase 2, task 2.4).

``KB_VERSION`` is the human release label; ``kb_manifest.json`` pins the
SHA-256 of every data file at that version plus the detached Ed25519
signature (``kb_manifest.json.sig``). Detectors load the version into every
``RiskResult``; the manifest is verified at release time
(``scripts/verify_release.py``) and on threat-index load (warn by default,
refuse when ``DK_REQUIRE_SIGNATURES=1``).

Regenerate after any KB rebuild: ``python scripts/sign_release.py --kb-only``
rebuilds the manifest and signs it in one step.
"""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from models.signing import TRUSTED_KEYS_DIR, verify_file

log = logging.getLogger("knowledge_base")

KB_VERSION = "1.0.0"

#: Data files covered by the manifest (manifest/signature excluded).
KB_FILES = (
    "scam_taxonomy.json",
    "indian_scam_patterns.json",
    "brand_domains.json",
    "verified_domains.json",
    "imported_rules_v5_original.json",
)

MANIFEST_NAME = "kb_manifest.json"
VERSION_NAME = "KB_VERSION"


@dataclass(frozen=True)
class KBVerification:
    valid: bool
    status: str  # valid | unsigned | tampered | invalid | error
    kb_version: str = "unknown"
    detail: str = ""
    files_checked: int = 0


def kb_dir() -> Path:
    return Path(__file__).resolve().parent


def get_kb_version(directory: Path | None = None) -> str:
    """Return the KB release label, ``"unknown"`` when unreadable."""
    path = (Path(directory) if directory else kb_dir()) / VERSION_NAME
    try:
        version = path.read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
    return version.splitlines()[0].strip() if version else "unknown"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(
    directory: Path | None = None, *, kb_version: str | None = None
) -> dict[str, Any]:
    """Hash every KB data file and write ``kb_manifest.json``.

    Returns the manifest dict. Raises ``FileNotFoundError`` when a data
    file is missing so a partial KB can never be (re-)sealed silently.
    """
    root = Path(directory) if directory else kb_dir()
    version = kb_version or get_kb_version(root)
    files: dict[str, str] = {}
    for name in KB_FILES:
        target = root / name
        if not target.is_file():
            raise FileNotFoundError(f"KB data file missing: {name}")
        files[name] = _sha256(target)
    from datasets.downloaders import utcnow

    manifest = {
        "format": "digital-kavach-kb-manifest/v1",
        "kb_version": version,
        "generated_at": utcnow(),
        "files": files,
    }
    (root / MANIFEST_NAME).write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def verify_kb(
    directory: Path | None = None,
    *,
    trusted_keys_dir: Path | None = None,
) -> KBVerification:
    """Verify manifest hashes, version coherence and the manifest signature."""
    root = Path(directory) if directory else kb_dir()
    version = get_kb_version(root)
    manifest_path = root / MANIFEST_NAME
    if not manifest_path.is_file():
        return KBVerification(False, "unsigned", version, "kb_manifest.json missing")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return KBVerification(False, "error", version, f"unreadable manifest: {exc}")
    if manifest.get("kb_version") != version:
        return KBVerification(
            False, "invalid", version,
            f"manifest kb_version {manifest.get('kb_version')!r} != {VERSION_NAME} {version!r}",
        )
    pinned = manifest.get("files")
    if not isinstance(pinned, dict):
        return KBVerification(False, "invalid", version, "manifest has no file table")
    for name in KB_FILES:
        expected = pinned.get(name)
        target = root / name
        if not isinstance(expected, str) or not target.is_file():
            return KBVerification(
                False, "tampered", version, f"KB file missing or unpinned: {name}")
        if _sha256(target) != expected:
            return KBVerification(
                False, "tampered", version, f"KB file modified after sealing: {name}")
    verdict = verify_file(
        manifest_path,
        trusted_keys_dir=trusted_keys_dir or TRUSTED_KEYS_DIR,
    )
    if verdict.valid:
        return KBVerification(True, "valid", version,
                              f"signed by {verdict.key_id}", len(KB_FILES))
    if verdict.status == "unsigned":
        return KBVerification(False, "unsigned", version,
                              "manifest has no .sig sidecar", len(KB_FILES))
    return KBVerification(False, "invalid", version,
                          f"manifest signature {verdict.status}: {verdict.detail}",
                          len(KB_FILES))
