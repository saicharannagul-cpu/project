"""Voice-message and call-recording scanning for Digital Kavach.

Why this exists
---------------
A large share of Indian fraud arrives as *speech*: "digital arrest" video calls,
fake bank/RBI officers, loan-recovery threats and WhatsApp voice notes. Those
never reach the text detector because nobody types them out.

TinyASR closes that gap locally: the recording is transcribed **on the device**
with a ~30 MiB quantised model, and the existing explainable text detector then
grades the transcript. No audio and no transcript leaves the machine, and no
paid API is involved.

Honesty rules implemented here
------------------------------
* An unavailable, failed or empty transcription produces **no verdict at all** -
  never ``SAFE``. A missing transcript is reported as such.
* A machine transcript cannot *certify* legitimacy, so
  ``SAFE_WITH_SUFFICIENT_EVIDENCE`` from the text detector is downgraded to
  ``UNVERIFIED`` with the original evidence preserved. Mis-recognition can
  invent or drop words; the false-safety risk is not worth the convenience.
* Speech-to-text errors are surfaced as caveats, and the transcript is always
  shown next to the verdict so a human can check the evidence.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from detection.asr.audio import AudioError
from detection.asr.transcriber import (
    TRANSCRIPT_FAILED, TRANSCRIPT_NO_SPEECH, TRANSCRIPT_OK, TRANSCRIPT_UNAVAILABLE,
    TinyASRTranscriber,
)
from detection.risk_engine import ACTIONS

#: Verdict issued when a transcript exists but cannot certify legitimacy.
UNVERIFIED_VERDICT = "UNVERIFIED"

#: Policy tag written into the report when a SAFE verdict is withheld.
ASR_SAFE_VERDICT_POLICY = "asr-safe-verdict-not-issued"

DISCLAIMER = (
    "This verdict comes from a machine transcription, not from a human transcript. "
    "Speech-to-text errors, background noise and code-switching (for example Hinglish) "
    "can change the result. Always read the transcript before acting on it, and verify "
    "money or credential requests through the organisation's official app or phone number."
)

SETUP_STEPS = (
    "git clone https://github.com/dkaraush/tinyasr.git && cd tinyasr",
    "cargo build --release --features c-api",
    "export DK_TINYASR_LIB=\"$PWD/target/release/libtinyasr.so\"  "
    "# libtinyasr.dylib on macOS, tinyasr.dll on Windows",
    "python scripts/fetch_tinyasr_models.py --languages hi,mr,en",
)


def _scan_transcript(engine: Any, text: str) -> dict[str, Any]:
    """Run the existing message detector over a transcript (no LogWrite)."""
    result = engine.scan_message(text) if hasattr(engine, "scan_message") else engine.scan(text, "message")
    payload = result.as_dict() if hasattr(result, "as_dict") else dict(result)
    return payload


def _downgrade_unsafe_safe_verdict(payload: dict[str, Any], *, transcript: str) -> dict[str, Any]:
    """Withhold ``SAFE_WITH_SUFFICIENT_EVIDENCE`` for machine-transcribed speech."""
    if str(payload.get("verdict", "")).upper() != "SAFE_WITH_SUFFICIENT_EVIDENCE":
        return payload
    original = payload.get("verdict")
    payload = dict(payload)
    payload["verdict"] = UNVERIFIED_VERDICT
    payload["recommended_action"] = ACTIONS[UNVERIFIED_VERDICT]
    payload["explanation"] = (
        "The text detector found benign context in the machine transcript, but a "
        "speech-to-text transcript cannot certify that spoken content is legitimate. "
        "The result is therefore reported as UNVERIFIED. "
        + str(payload.get("explanation", "")).strip()
    ).strip()
    payload["asr_adjustment"] = {
        "policy": ASR_SAFE_VERDICT_POLICY,
        "original_verdict": original,
        "reason": "a machine transcript is not sufficient evidence of legitimacy",
        "transcript_excerpt": transcript[:200],
    }
    return payload


def scan_audio(engine: Any, data: bytes, *, filename: str = "", language: str | None = None,
               transcriber: TinyASRTranscriber | None = None,
               progress: Callable[[float], None] | None = None) -> dict[str, Any]:
    """Transcribe untrusted audio locally, then grade the transcript.

    ``engine`` is a :class:`detection.risk_engine.RiskEngine` (or anything with
    ``scan_message``). The return value is JSON-serialisable and always carries
    an ``asr.status`` so the caller can distinguish "no speech" from
    "TinyASR is not installed" from "analysis failed".
    """
    own_transcriber = transcriber is None
    transcriber = transcriber or TinyASRTranscriber()
    report: dict[str, Any] = {
        "input_type": "audio",
        "audio": None,
        "asr": {"status": TRANSCRIPT_UNAVAILABLE, "available": False,
                "notes": [], "error": "", "setup": list(SETUP_STEPS)},
        "transcript": "",
        "risk": None,
        "verdict": None,
        "risk_score": None,
        "transcript_derived": False,
        "disclaimer": DISCLAIMER,
    }
    try:
        status = transcriber.status()
        if not status.available:
            report["asr"].update({
                "status": TRANSCRIPT_UNAVAILABLE,
                "error": "; ".join(status.reasons) or "TinyASR is not available",
                "reasons": list(status.reasons),
                "library_version": status.lib_version,
                "models_dir": status.models_dir,
                "installed_packs": list(status.installed_packs),
            })
            return report

        try:
            decoded, transcript = transcriber.decode_and_transcribe(
                data, filename=filename, language=language, progress=progress)
        except AudioError as exc:  # pragma: no cover - decode_and_transcribe maps this
            report["asr"].update({"status": TRANSCRIPT_FAILED, "error": str(exc)})
            return report

        report["audio"] = decoded.as_dict() if decoded is not None else None
        report["asr"] = {
            "status": transcript.status,
            "available": True,
            **transcript.as_dict(),
            "setup": [],
        }
        report["transcript"] = transcript.text
        if transcript.status != TRANSCRIPT_OK or not transcript.text.strip():
            if transcript.status == TRANSCRIPT_NO_SPEECH:
                report["asr"]["error"] = (
                    "no speech was recognised; this recording was NOT analysed and is "
                    "neither safe nor unsafe")
            elif not report["asr"].get("error"):
                report["asr"]["error"] = transcript.error or "transcription did not produce text"
            return report

        payload = _scan_transcript(engine, transcript.text)
        payload = _downgrade_unsafe_safe_verdict(payload, transcript=transcript.text)
        if str(payload.get("verdict", "")).upper() == "INVALID_INPUT":
            report["asr"]["error"] = "the transcript was too short to analyse"
            return report
        report["risk"] = payload
        report["verdict"] = payload.get("verdict")
        report["risk_score"] = payload.get("risk_score")
        report["transcript_derived"] = True
        return report
    finally:
        if own_transcriber:
            try:
                transcriber.close()
            except Exception:  # noqa: BLE001 - cleanup must not mask the report
                pass


def scan_audio_file(engine: Any, path: Path | str, *, language: str | None = None,
                    transcriber: TinyASRTranscriber | None = None,
                    progress: Callable[[float], None] | None = None) -> dict[str, Any]:
    """Convenience wrapper for CLI use: read a file, then :func:`scan_audio`."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"audio file not found: {file_path}")
    return scan_audio(engine, file_path.read_bytes(), filename=file_path.name,
                      language=language, transcriber=transcriber, progress=progress)


def quick_report(report: dict[str, Any]) -> str:
    """One-line summary for CLI/log output (never invents a verdict)."""
    asr = report.get("asr") or {}
    verdict = report.get("verdict")
    if verdict:
        return f"{verdict} (risk {report.get('risk_score')}) from transcript [{asr.get('status')}]"
    return f"NO VERDICT [{asr.get('status')}]: {asr.get('error') or 'no text to analyse'}"


__all__ = [
    "ASR_SAFE_VERDICT_POLICY", "DISCLAIMER", "SETUP_STEPS", "UNVERIFIED_VERDICT",
    "quick_report", "scan_audio", "scan_audio_file",
]
