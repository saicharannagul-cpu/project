#!/usr/bin/env python3
"""Digital Kavach - offline-first Indian scam detection CLI.

Examples:
  python main.py scan --type message --value "Your OTP is 771204. Never share this code."
  python main.py scan --type url --value "https://sb1.example/verify"
  python main.py scan --type qr --value "upi://pay?pa=shop@ybl&am=500"
  python main.py voice --input data/raw/call_recording.wav --lang hi
  python main.py batch --input data/synthetic/indian_holdout_eval.csv --column text
  python main.py status
"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def _engine(log_predictions: bool = True):
    from detection.risk_engine import RiskEngine
    return RiskEngine(log_predictions=log_predictions)


def cmd_scan(args: argparse.Namespace) -> int:
    e = _engine(log_predictions=not args.no_log)
    r = e.scan(args.value, args.type, sender=args.sender)
    print(json.dumps(r.as_dict(), ensure_ascii=False, indent=2))
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    import csv
    from datasets.redaction import redact_text
    p = Path(args.input)
    if not p.exists():
        print(json.dumps({"error": f"input file not found: {p}"}), file=sys.stderr)
        return 2
    if p.stat().st_size > args.max_bytes:
        print(json.dumps({"error": f"input file exceeds --max-bytes cap ({args.max_bytes} bytes)"}),
              file=sys.stderr)
        return 2
    e = _engine(log_predictions=False)

    def _preview(value: str) -> str:
        snippet = (value or "")[:120]
        return redact_text(snippet) if args.redact else snippet

    def _record(value: str) -> dict:
        try:
            r = e.scan(value, args.type)
            return {"input": _preview(value), "verdict": r.verdict, "score": r.risk_score,
                    "confidence": r.confidence,
                    "indicators": [i["id"] for i in r.matched_indicators]}
        except Exception as exc:  # noqa: BLE001 - one bad row must not abort the batch
            return {"input": _preview(value), "error": type(exc).__name__}

    scanned, row_errors, truncated = 0, 0, 0
    stream = open(args.output_jsonl, "w", encoding="utf-8") if args.output_jsonl else None
    out: list[dict] | None = [] if stream is None else None
    try:
        with p.open(encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                if scanned >= args.max_rows:
                    truncated += 1
                    continue
                record = _record(row.get(args.column, ""))
                scanned += 1
                if "error" in record:
                    row_errors += 1
                if stream is not None:
                    stream.write(json.dumps(record, ensure_ascii=False) + "\n")
                else:
                    assert out is not None
                    out.append(record)
    finally:
        if stream is not None:
            stream.close()
    summary = {"scanned": scanned, "row_errors": row_errors,
               "rows_skipped_over_max_rows": truncated,
               "max_rows": args.max_rows, "redacted": bool(args.redact)}
    if stream is not None:
        summary["output_jsonl"] = args.output_jsonl
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(json.dumps({"results": out, "summary": summary},
                         ensure_ascii=False, indent=2))
    return 0


def cmd_voice(args: argparse.Namespace) -> int:
    """Transcribe a local recording with TinyASR and grade the transcript."""
    from config.settings import SETTINGS
    from detection.asr.transcriber import TinyASRTranscriber
    from detection.voice_detector import quick_report, scan_audio_file

    path = Path(args.input)
    if not path.is_file():
        print(json.dumps({"error": f"audio file not found: {path}"}), file=sys.stderr)
        return 2
    if path.stat().st_size > args.max_bytes:
        print(json.dumps({"error": f"audio file exceeds --max-bytes ({args.max_bytes} bytes)"}),
              file=sys.stderr)
        return 2
    transcriber = TinyASRTranscriber(
        threads=args.threads or SETTINGS.asr_threads,
        allow_network=args.allow_download,
        max_seconds=args.max_seconds,
        max_bytes=args.max_bytes,
        model_cache_size=SETTINGS.asr_model_cache,
    )
    progress = None
    if args.progress:  # pragma: no cover - terminal UI
        def _print_progress(value: float) -> None:
            print(f"\rtranscribing… {value * 100:5.1f}%", end="", file=sys.stderr, flush=True)

        progress = _print_progress
    try:
        engine = _engine(log_predictions=not args.no_log)
        report = scan_audio_file(engine, path, language=args.lang,
                                 transcriber=transcriber, progress=progress)
    finally:
        transcriber.close()
    if args.progress:  # pragma: no cover - terminal UI
        print("\r", end="", file=sys.stderr)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not report.get("verdict"):
        print(quick_report(report), file=sys.stderr)
        return 3
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from database.repository import Repository, ThreatIndex
    from models.prediction import available_models, load_model, load_metadata
    from config.settings import MODELS
    idx = ThreatIndex.load()
    model_names = ("url_model", "message_model", "brand_model", "category_model")
    runtime_models = {}
    for model_name in model_names:
        metadata = load_metadata(model_name)
        artifact_loaded = load_model(model_name) is not None
        if model_name == "url_model":
            from features.url_features import ML_FEATURES
            schema_ok = list(metadata.get("feature_set", [])) == list(ML_FEATURES)
        elif model_name == "message_model":
            schema_ok = metadata.get("feature_schema_version") == "message-kb-taxonomy-v1"
        elif model_name == "brand_model":
            schema_ok = metadata.get("training_policy_version") == "curated-official-domain-negatives-v1"
        else:
            schema_ok = metadata.get("feature_schema_version") == "category-kb-taxonomy-v1"
        runtime_models[model_name] = {
            "artifact_exists": (MODELS / f"{model_name}.joblib").is_file(),
            "metadata_exists": (MODELS / f"{model_name}.metadata.json").is_file(),
            "integrity_loadable": artifact_loaded,
            "schema_compatible": schema_ok,
            "runtime_ready": bool(artifact_loaded and schema_ok),
            "version": metadata.get("version", "none"),
        }
    version_file = ROOT / "VERSION"
    engine_version = version_file.read_text(encoding="utf-8").strip() if version_file.is_file() else "unknown"
    strict_ready = all(m["runtime_ready"] for m in runtime_models.values())
    try:
        db_counts = Repository().counts()
    except Exception as exc:  # noqa: BLE001 - status must report, not crash
        db_counts, db_error = {}, type(exc).__name__
    else:
        db_error = ""
    info = {
        "engine_version": engine_version,
        "expected_models": list(model_names),
        "strict_ready": strict_ready,
        "database_tables": db_counts,
        "database_error": db_error,
        "models": {m: (MODELS / f"{m}.metadata.json").exists() for m in available_models()},
        "model_runtime": runtime_models,
        "offline_index": {
            "verified_phishing_urls": len(idx.phishing_urls),
            "malware_urls": len(idx.malware_urls),
            "suspicious_unverified_urls": len(idx.suspicious_urls),
            "tranco_domains": len(idx.tranco_ranks),
            "official_domains": len(idx.official_domains),
        },
        "network_required_for_scanning": False,
    }
    try:
        from detection.asr.transcriber import TinyASRTranscriber
        info["voice_asr"] = TinyASRTranscriber().status().as_dict()
    except Exception as exc:  # noqa: BLE001 - status must never crash
        info["voice_asr"] = {"available": False,
                             "reasons": [f"voice ASR status failed ({type(exc).__name__})"]}
    print(json.dumps(info, ensure_ascii=False, indent=2))
    if getattr(args, "strict", False) and not strict_ready:
        print("status --strict: one or more expected models is not runtime-ready",
              file=sys.stderr)
        return 3
    return 0


def _run_script(module: str, extra: list[str]) -> int:
    import runpy
    sys.argv = [module] + extra
    try:
        runpy.run_path(str(ROOT / "scripts" / f"{module}.py"), run_name="__main__")
        return 0
    except SystemExit as exc:
        return int(exc.code or 0)


def _configure_stdio_utf8() -> None:
    """Make JSON/Hindi/Marathi CLI output deterministic on Windows and Unix."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="backslashreplace")


def main() -> int:
    _configure_stdio_utf8()
    ap = argparse.ArgumentParser(description="Digital Kavach offline scam detection")
    sub = ap.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a URL, message or QR payload")
    s.add_argument("--value", required=True)
    s.add_argument("--type", default="auto", choices=["auto", "url", "message", "qr"])
    s.add_argument("--sender", default=None)
    s.add_argument("--no-log", action="store_true", help="do not write a prediction log row")
    s.set_defaults(func=cmd_scan)

    v = sub.add_parser("voice", help="transcribe a call recording locally and scan the transcript")
    v.add_argument("--input", required=True, help="path to a local audio file (never uploaded)")
    v.add_argument("--lang", default="auto",
                   help="language code (hi, mr, en, ta, ...) or 'auto' for tinylid detection")
    v.add_argument("--threads", type=int, default=None,
                   help="TinyASR worker threads (default: DK_ASR_THREADS or 4)")
    v.add_argument("--max-seconds", type=int, default=300,
                   help="reject audio longer than this (default 300)")
    v.add_argument("--max-bytes", type=int, default=25_000_000,
                   help="reject audio larger than this (default 25000000)")
    v.add_argument("--allow-download", action="store_true",
                   help="permit downloading a missing model pack (network)")
    v.add_argument("--progress", action="store_true", help="print progress to stderr")
    v.add_argument("--no-log", action="store_true", help="do not write a prediction log row")
    v.set_defaults(func=cmd_voice)

    b = sub.add_parser("batch", help="scan a CSV column")
    b.add_argument("--input", required=True)
    b.add_argument("--column", default="text")
    b.add_argument("--type", default="message", choices=["auto", "url", "message", "qr"])
    b.add_argument("--max-rows", type=int, default=10_000,
                   help="scan at most this many rows (default 10000)")
    b.add_argument("--max-bytes", type=int, default=50_000_000,
                   help="reject input files larger than this many bytes (default 50000000)")
    b.add_argument("--output-jsonl", default=None,
                   help="stream one JSON result per line to this file instead of stdout")
    b.add_argument("--no-redact", dest="redact", action="store_false",
                   help="disable PII redaction of input previews (redaction is on by default)")
    b.set_defaults(func=cmd_batch, redact=True)

    st = sub.add_parser("status", help="show offline database and model status")
    st.add_argument("--strict", action="store_true",
                    help="exit 3 unless every expected model is runtime-ready")
    st.set_defaults(func=cmd_status)

    for name, script in [("collect", "collect_data"), ("clean", "clean_data"),
                         ("train", "train_models"), ("evaluate", "evaluate_models"),
                         ("update", "update_intelligence"), ("report", "generate_reports")]:
        p = sub.add_parser(name, help=f"run scripts/{script}.py")
        p.add_argument("extra", nargs="*", help="arguments passed to the script")
        if name == "train":
            p.add_argument("--task", choices=["all", "url", "message", "brand", "category"], default=None)
            p.set_defaults(func=lambda a, s=script: _run_script(
                s, (["--task", a.task] if a.task else []) + a.extra))
        else:
            p.set_defaults(func=lambda a, s=script: _run_script(s, a.extra))
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
