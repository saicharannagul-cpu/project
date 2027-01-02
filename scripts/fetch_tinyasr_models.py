#!/usr/bin/env python3
"""Fetch and unpack TinyASR speech models for Digital Kavach voice scans.

This is the *only* step in the voice feature that needs the network, and it is
explicit: nothing is downloaded while scanning. Model files come from
``huggingface.co/TelegramMessenger/TinyASR`` (Apache-2.0).

Examples
--------
    python scripts/fetch_tinyasr_models.py --list
    python scripts/fetch_tinyasr_models.py --languages hi,mr,en
    python scripts/fetch_tinyasr_models.py --india --dry-run
    python scripts/fetch_tinyasr_models.py --languages ta --offline   # cache only

The script applies the documented version rule: a pack is downloaded only when
its ``version`` is <= the local ``libtinyasr`` version (``--lib-version`` is
used as a fallback when the native library is not built yet).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from detection.asr.model_registry import (  # noqa: E402
    HELPER_CODES, INDIA_LANGUAGE_ORDER, ModelRegistry, ModelRegistryError,
    base_language, display_name, entry_filename, group_languages, normalize_code, resolve,
)

#: Published models.json currently carries version 10; used only when the
#: native library is unavailable and the caller did not pass --lib-version.
FALLBACK_LIB_VERSION = 10

#: Helpers needed for a complete offline voice scan.
REQUIRED_HELPERS = ("silero-vad", "tinylid")
OPTIONAL_HELPERS = ("tinypar",)


def plan_downloads(entries: list[dict], lib_version: int,
                   languages: list[str]) -> list[dict]:
    """Return the de-duplicated entries to download for ``languages``.

    ``hi`` also pulls the pack that contains Marathi and Urdu (``hi-mr-ur``);
    a pack is never downloaded twice. Helpers are appended once.
    """
    best = resolve(entries, lib_version)
    wanted: list[dict] = []
    seen: set[str] = set()
    for language in languages:
        key = normalize_code(language)
        entry = best.get(key) or best.get(base_language(key))
        if entry is None:
            raise ModelRegistryError(
                f"no pack provides {language!r} for library version {lib_version}")
        name = entry_filename(entry)
        if name in seen:
            continue
        seen.add(name)
        wanted.append(entry)
    for helper in (*REQUIRED_HELPERS, *OPTIONAL_HELPERS):
        entry = best.get(helper)
        if entry is None:
            continue
        name = entry_filename(entry)
        if name in seen:
            continue
        seen.add(name)
        wanted.append(entry)
    return wanted


def describe(entries: list[dict], lib_version: int) -> dict:
    """Human-readable catalogue for ``--list`` (no network)."""
    best = resolve(entries, lib_version)
    rows = []
    for row in group_languages(best):
        rows.append({
            "language": row["name"],
            "codes": row["variants"],
            "pack": entry_filename(row["pack"]),
            "version": row["version"],
            "url": row["pack"],
        })
    helpers = [{"helper": helper, "pack": entry_filename(best[helper]),
                "version": best[helper]["version"]}
               for helper in HELPER_CODES if helper in best]
    return {"library_version": lib_version, "languages": rows, "helpers": helpers}


def local_library_version() -> int | None:
    try:
        from detection.asr.tinyasr_binding import TinyASRLibrary

        return TinyASRLibrary().version
    except Exception:  # noqa: BLE001 - the library is optional for downloading
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Download TinyASR model packs into the local Digital Kavach cache")
    parser.add_argument("--languages", default="hi,mr,en",
                        help="comma-separated language codes (default: hi,mr,en)")
    parser.add_argument("--india", action="store_true",
                        help="fetch every Indian-language pack that is published")
    parser.add_argument("--list", action="store_true", help="list packs and exit")
    parser.add_argument("--dry-run", action="store_true", help="plan only, no download")
    parser.add_argument("--offline", action="store_true",
                        help="never touch the network; use the cached models.json only")
    parser.add_argument("--root", default=None,
                        help="cache directory (default: data/tinyasr or DK_TINYASR_DIR)")
    parser.add_argument("--lib-version", type=int, default=None,
                        help="tinyasr_version() to resolve against (default: probe the library)")
    parser.add_argument("--max-mb", type=int, default=96,
                        help="per-file download cap in MiB (default: 96)")
    parser.add_argument("--force", action="store_true", help="re-download existing files")
    args = parser.parse_args(argv)

    registry = ModelRegistry(args.root)
    try:
        entries = registry.entries(allow_network=not args.offline)
    except ModelRegistryError as exc:
        print(json.dumps({"error": str(exc), "offline": args.offline}, indent=2))
        return 2

    probed = local_library_version()
    lib_version = args.lib_version or probed or FALLBACK_LIB_VERSION
    warnings: list[str] = []
    if probed is None:
        warnings.append(
            f"libtinyasr was not found; resolving against version {lib_version}. "
            "Build the library and re-run if your version differs.")

    if args.list:
        payload = describe(entries, lib_version)
        payload["warnings"] = warnings
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    if args.india:
        languages = list(INDIA_LANGUAGE_ORDER)
    else:
        languages = [item.strip() for item in args.languages.split(",") if item.strip()]
    if not languages:
        print(json.dumps({"error": "no languages requested"}, indent=2))
        return 2

    try:
        planned = plan_downloads(entries, lib_version, languages)
    except ModelRegistryError as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 2

    report: dict = {
        "cache": str(registry.root),
        "models_dir": str(registry.models_dir),
        "library_version": lib_version,
        "requested": languages,
        "warnings": warnings,
        "downloaded": [],
        "skipped": [],
        "failed": [],
    }
    for entry in planned:
        target = registry.path_for(entry)
        if target.exists() and not args.force:
            report["skipped"].append({"file": target.name, "path": str(target)})
            continue
        if args.dry_run:
            report["downloaded"].append({"file": target.name, "would_download": entry["model"],
                                         "version": entry["version"]})
            continue
        try:
            path = registry.download(entry, max_bytes=args.max_mb * 1024 * 1024,
                                     overwrite=args.force)
        except ModelRegistryError as exc:
            report["failed"].append({"file": target.name, "error": str(exc)})
            continue
        report["downloaded"].append({
            "file": path.name,
            "path": str(path),
            "version": entry["version"],
            "size_mb": round(path.stat().st_size / (1024 * 1024), 2),
            "languages": [display_name(code) if code not in HELPER_CODES else code
                          for code in entry["languages"]],
        })
    report["ok"] = not report["failed"]
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
