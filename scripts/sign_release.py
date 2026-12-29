#!/usr/bin/env python3
"""Sign release artifacts with the offline Ed25519 release key (Phase 2).

Signs every ``*.joblib`` in the models directory, rebuilds and signs
``knowledge_base/kb_manifest.json``, and signs ``config/thresholds.json``.
The private seed is read from ``DK_SIGNING_KEY`` (hex), ``--key-file`` or
``--key-hex`` (discouraged: visible in process listings) and is never
printed. See ``docs/KEY_CEREMONY.md`` for the key ceremony.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config.settings import KB, MODELS  # noqa: E402
from datasets.downloaders import utcnow  # noqa: E402
from knowledge_base import build_manifest  # noqa: E402
from models.signing import sign_file  # noqa: E402

THRESHOLDS = ROOT / "config" / "thresholds.json"


def _read_seed(args: argparse.Namespace) -> bytes:
    raw = args.key_hex or os.environ.get("DK_SIGNING_KEY", "")
    if args.key_file:
        raw = Path(args.key_file).read_text(encoding="utf-8").strip()
    raw = raw.strip().lower().removeprefix("0x")
    try:
        seed = bytes.fromhex(raw)
    except ValueError:
        raise SystemExit("error: signing seed is not valid hex")
    if len(seed) != 32:
        raise SystemExit("error: signing seed must be 32 bytes (64 hex chars)")
    return seed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-id", default=os.environ.get("DK_SIGNING_KEY_ID", ""),
                        help="signer id recorded in sidecars (or DK_SIGNING_KEY_ID)")
    parser.add_argument("--key-hex", default="",
                        help="32-byte seed as hex (prefer DK_SIGNING_KEY or --key-file)")
    parser.add_argument("--key-file", default="",
                        help="file containing the seed hex (mode 0600 recommended)")
    parser.add_argument("--models-dir", type=Path, default=MODELS)
    parser.add_argument("--kb-dir", type=Path, default=KB)
    parser.add_argument("--thresholds", type=Path, default=THRESHOLDS)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--models-only", action="store_true")
    scope.add_argument("--kb-only", action="store_true")
    scope.add_argument("--thresholds-only", action="store_true")
    args = parser.parse_args()
    if not args.key_id:
        parser.error("--key-id (or DK_SIGNING_KEY_ID) is required")
    seed = _read_seed(args)
    signed_at = utcnow()
    signed: list[str] = []

    if not args.kb_only and not args.thresholds_only:
        artifacts = sorted(args.models_dir.glob("*.joblib")) if args.models_dir.is_dir() else []
        for artifact in artifacts:
            sign_file(artifact, seed=seed, key_id=args.key_id, signed_at=signed_at)
            signed.append(str(artifact))
    if not args.models_only and not args.thresholds_only:
        build_manifest(args.kb_dir)  # reseal hashes, then sign the seal
        manifest = args.kb_dir / "kb_manifest.json"
        sign_file(manifest, seed=seed, key_id=args.key_id, signed_at=signed_at)
        signed.append(str(manifest))
    if not args.models_only and not args.kb_only:
        if not args.thresholds.is_file():
            raise SystemExit(f"error: thresholds file missing: {args.thresholds}")
        sign_file(args.thresholds, seed=seed, key_id=args.key_id, signed_at=signed_at)
        signed.append(str(args.thresholds))

    print(json.dumps({"key_id": args.key_id, "signed_at": signed_at,
                      "signed": signed}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
