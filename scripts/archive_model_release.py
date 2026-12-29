#!/usr/bin/env python3
"""Archive the active model artifacts with a SHA-256 manifest before promotion."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from models.release_manager import archive_current_models
from config.settings import MODELS

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--models-dir", type=Path, default=MODELS)
    parser.add_argument("--releases-dir", type=Path, default=ROOT / "models" / "releases")
    parser.add_argument("--key-id", default="",
                        help="embed Ed25519 signatures under this signer id "
                             "(seed read from DK_SIGNING_KEY)")
    args = parser.parse_args()
    signer = None
    if args.key_id:
        import os
        try:
            seed = bytes.fromhex(os.environ.get("DK_SIGNING_KEY", "").strip())
        except ValueError:
            parser.error("DK_SIGNING_KEY is not valid hex")
        if len(seed) != 32:
            parser.error("DK_SIGNING_KEY must hold the 32-byte seed hex")
        signer = (args.key_id, seed)
    try:
        result = archive_current_models(args.models_dir, args.releases_dir,
                                        args.release_id, signer=signer)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
