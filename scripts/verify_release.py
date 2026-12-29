#!/usr/bin/env python3
"""Verify release-artifact signatures and KB/threshold integrity (Phase 2).

Checks every ``*.joblib`` sidecar, the knowledge-base manifest (hashes plus
signature) and the signed threshold set. A present-but-bad signature always
fails; missing sidecars fail only with ``--strict``. ``--require-models``
fails when no model artifacts exist (release job after training); without it
an empty models directory is reported, not failed (clean clones).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config.settings import KB, MODELS  # noqa: E402
from detection.evidence_aggregator import load_thresholds  # noqa: E402
from knowledge_base import verify_kb  # noqa: E402
from models.signing import TRUSTED_KEYS_DIR, verify_file  # noqa: E402

THRESHOLDS = ROOT / "config" / "thresholds.json"


def verify_release(models_dir: Path, kb_dir: Path, thresholds: Path,
                   trusted_keys_dir: Path, *, strict: bool,
                   require_models: bool) -> dict:
    failures: list[str] = []
    warnings: list[str] = []
    checked = {"models": [], "kb": {}, "thresholds": {}}

    artifacts = sorted(models_dir.glob("*.joblib")) if models_dir.is_dir() else []
    if require_models and not artifacts:
        failures.append(f"no model artifacts in {models_dir}")
    for artifact in artifacts:
        verdict = verify_file(artifact, trusted_keys_dir=trusted_keys_dir)
        checked["models"].append({"artifact": artifact.name, "status": verdict.status,
                                  "key_id": verdict.key_id, "detail": verdict.detail})
        if verdict.valid:
            continue
        if verdict.status == "unsigned" and not strict:
            warnings.append(f"{artifact.name}: unsigned (non-strict)")
        else:
            failures.append(f"{artifact.name}: {verdict.status} ({verdict.detail})")

    kb = verify_kb(kb_dir, trusted_keys_dir=trusted_keys_dir)
    checked["kb"] = {"status": kb.status, "kb_version": kb.kb_version,
                     "detail": kb.detail, "files_checked": kb.files_checked}
    if not kb.valid:
        if kb.status == "unsigned" and not strict:
            warnings.append(f"knowledge base: {kb.detail} (non-strict)")
        else:
            failures.append(f"knowledge base: {kb.status} ({kb.detail})")

    thresholds_set = load_thresholds(thresholds, trusted_keys_dir=trusted_keys_dir)
    checked["thresholds"] = {"version": thresholds_set.version,
                             "source": thresholds_set.source,
                             "verified": thresholds_set.verified}
    if not thresholds_set.verified:
        message = f"thresholds {thresholds.name}: not verified, compiled defaults in force"
        if strict:
            failures.append(message)
        else:
            warnings.append(message + " (non-strict)")

    return {"ok": not failures, "strict": strict, "failures": failures,
            "warnings": warnings, "checked": checked}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models-dir", type=Path, default=MODELS)
    parser.add_argument("--kb-dir", type=Path, default=KB)
    parser.add_argument("--thresholds", type=Path, default=THRESHOLDS)
    parser.add_argument("--trusted-keys", type=Path, default=TRUSTED_KEYS_DIR)
    parser.add_argument("--strict", action="store_true",
                        help="missing sidecars fail instead of warning")
    parser.add_argument("--require-models", action="store_true",
                        help="fail when no model artifacts exist")
    args = parser.parse_args()
    report = verify_release(args.models_dir, args.kb_dir, args.thresholds,
                            args.trusted_keys, strict=args.strict,
                            require_models=args.require_models)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
