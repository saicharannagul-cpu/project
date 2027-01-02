"""Streamlit interface for the Digital Kavach offline scam-detection engine.

Run from the repository root with: streamlit run app.py
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any

import streamlit as st

ROOT = Path(__file__).resolve().parent

#: Matches the engine's MAX_MESSAGE_CHARS/MAX_QR_CHARS scan limit so the UI
#: rejects oversized input before analysis is attempted.
UI_MAX_INPUT_CHARS = 50_000

#: Audio uploads are capped before decoding or ASR inference.
UI_MAX_AUDIO_MB = 25
AUDIO_TYPES = ["wav", "mp3", "m4a", "aac", "ogg", "opus", "flac", "webm", "amr", "caf"]


def is_ui_authorized(provided: str | None) -> bool:
    """Return True when the UI may be used.

    When ``DK_UI_TOKEN`` is unset the local UI stays open (single-user
    default). When set, the exact token value is required.
    """
    expected = os.environ.get("DK_UI_TOKEN", "")
    if not expected:
        return True
    return secrets.compare_digest(provided or "", expected)


@st.cache_resource(show_spinner=False)
def get_engine():
    """Reuse the in-process detector; disable raw-input prediction logging in the UI."""
    from detection.risk_engine import RiskEngine
    return RiskEngine(log_predictions=False)


def scan_input(value: str, scan_type: str, sender: str | None = None) -> dict[str, Any]:
    """Run one scan through the existing engine without logging raw UI input."""
    if not isinstance(value, str):
        raise TypeError("Scan input must be text")
    if not value.strip():
        raise ValueError("Enter a message, URL or QR payload first.")
    result = get_engine().scan(value, scan_type, sender=sender.strip() or None if sender else None)
    return result.as_dict()


@st.cache_resource(show_spinner=False)
def get_asr_transcriber():
    """Load TinyASR once per process; never downloads models implicitly."""
    from config.settings import SETTINGS
    from detection.asr.transcriber import TinyASRTranscriber
    return TinyASRTranscriber(
        threads=SETTINGS.asr_threads,
        allow_network=SETTINGS.asr_allow_download,
        max_seconds=SETTINGS.asr_max_seconds,
        max_bytes=SETTINGS.asr_max_upload_mb * 1024 * 1024,
        model_cache_size=SETTINGS.asr_model_cache,
    )


def scan_audio_input(data: bytes, filename: str, language: str | None) -> dict[str, Any]:
    """Transcribe a local recording and grade the transcript (no upload, no log row)."""
    from detection.voice_detector import scan_audio
    return scan_audio(get_engine(), data, filename=filename, language=language,
                      transcriber=get_asr_transcriber())


def voice_language_options(status) -> list[tuple[str, str]]:
    """Picker entries for installed packs: auto-detection first, then languages."""
    options: list[tuple[str, str]] = [("auto", "Auto-detect spoken language")]
    for row in status.languages:
        if not row["installed"]:
            continue
        default = row["variants"][0] if row["variants"] else row["code"]
        options.append((default, row["name"]))
    return options


def render_asr_setup(status) -> None:
    """Explain exactly what is missing and how to install it, without guessing."""
    from detection.voice_detector import SETUP_STEPS
    st.info(
        "Voice scans need a one-time local install: the TinyASR native library plus a "
        "~30 MB speech pack per language group. Text, URL and QR scanning keep working "
        "without it."
    )
    for reason in status.reasons:
        st.markdown(f"- {reason}")
    st.markdown("**Install (once, on this machine)**")
    st.code("\n".join(SETUP_STEPS), language="bash")
    with st.expander("Where Digital Kavach looks"):
        st.write(f"**Model cache:** `{status.models_dir}`")
        st.write(f"**Library path:** `{status.lib_path or 'not found'}`")
        st.caption("Set DK_TINYASR_LIB and DK_TINYASR_DIR to override both.")


def render_voice_result(report: dict[str, Any]) -> None:
    """Show the local transcript next to the verdict it produced."""
    from detection.voice_detector import DISCLAIMER
    asr = report.get("asr") or {}
    audio = report.get("audio") or {}
    status = str(asr.get("status", "unknown"))
    if audio:
        bits = [f"{audio.get('duration_s', 0):.1f}s audio",
                f"{audio.get('source_format', 'audio')}",
                f"{audio.get('source_sample_rate', '?')} Hz"]
        if audio.get("source_channels", 1) > 1:
            bits.append(f"{audio['source_channels']} channels")
        st.caption(" · ".join(bits))
    if asr.get("language_name"):
        confidence = asr.get("language_probability")
        detected = "detected" if asr.get("language_auto_detected") else "selected"
        suffix = f" ({confidence:.2f})" if asr.get("language_auto_detected") else ""
        st.caption(f"Language {detected}: **{asr['language_name']}**{suffix} · "
                   f"model pack `{asr.get('model_pack', 'n/a')}`")
    if report.get("verdict"):
        render_result(report["risk"])
        st.warning(DISCLAIMER)
    else:
        st.error(asr.get("error") or "No verdict was produced for this audio.")
        st.caption("Audio that could not be transcribed is never reported as safe.")
        if status == "unavailable":
            st.caption("See the setup steps above.")
    if report.get("transcript"):
        st.markdown("**Local transcript** (machine-generated, check it before acting)")
        st.text_area("Transcript", value=report["transcript"], height=200,
                     disabled=True, label_visibility="collapsed")
    with st.expander("Transcript detail"):
        words = asr.get("words") or []
        if words:
            st.dataframe(words, use_container_width=True, hide_index=True)
        else:
            st.caption("No word-level timings were returned.")
        st.json({
            "asr_status": status,
            "audio_duration_s": audio.get("duration_s"),
            "elapsed_s": asr.get("elapsed_s"),
            "real_time_factor": asr.get("real_time_factor"),
            "beam": asr.get("beam"),
            "library_version": asr.get("library_version"),
            "model_pack": asr.get("model_pack"),
            "audio_notes": audio.get("notes", []),
            "notes": asr.get("notes", []),
            "verdict_adjustment": (report.get("risk") or {}).get("asr_adjustment"),
        })


def get_runtime_status() -> dict[str, Any]:
    """Read model metadata and database counts without deserializing model files."""
    from config.settings import MODELS
    from database.repository import Repository
    from models.prediction import available_models, load_metadata

    models = []
    for name in available_models():
        metadata = load_metadata(name)
        models.append({
            "name": name,
            "metadata_present": bool(metadata),
            "trained_at": metadata.get("trained_at") or metadata.get("created_at") or "Not recorded",
            "dataset_hashes": len(metadata.get("dataset_sha256", {})),
            "path": str(MODELS / f"{name}.joblib"),
        })
    try:
        database_counts = Repository().counts()
        database_status = "Available"
    except Exception as exc:  # noqa: BLE001 - status page must remain usable without DB
        database_counts = {}
        database_status = f"Unavailable ({type(exc).__name__})"
    return {"models": models, "database_counts": database_counts,
            "database_status": database_status}


def render_result(result: dict[str, Any]) -> None:
    verdict = str(result.get("verdict", "UNVERIFIED")).upper()
    score = float(result.get("risk_score", 0.0))
    confidence = float(result.get("confidence", 0.0))
    colors = {"SCAM": "🔴", "SUSPICIOUS": "🟠",
              "SAFE_WITH_SUFFICIENT_EVIDENCE": "🟢", "UNVERIFIED": "⚪",
              "INSUFFICIENT_EVIDENCE": "🟡", "INVALID_INPUT": "⬜",
              "ANALYSIS_FAILED": "⚠️"}
    st.subheader(f"{colors.get(verdict, '⚪')} {verdict}")
    c1, c2, c3 = st.columns(3)
    c1.metric("Risk score", f"{score:.1f} / 100")
    c2.metric("Confidence indicator", f"{confidence * 100:.0f}%")
    c3.metric("Input analysed", str(result.get("input_type", "unknown")).title())
    st.progress(max(0.0, min(1.0, score / 100.0)))
    st.info(result.get("explanation", "No explanation was returned."))
    st.markdown("**Recommended action**")
    st.write(result.get("recommended_action", "Verify through official channels."))
    dimensions = result.get("dimensions") or {}
    if dimensions:
        st.markdown("**Risk dimensions**")
        st.bar_chart({k.replace("_", " ").title(): float(v) for k, v in dimensions.items()})
    indicators = result.get("matched_indicators") or []
    st.markdown(f"**Matched evidence ({len(indicators)})**")
    if indicators:
        st.dataframe(indicators, use_container_width=True, hide_index=True)
    else:
        st.caption("No indicators were matched. This is not proof that the content is safe.")
    with st.expander("Technical details"):
        st.json({
            "model_version": result.get("model_version", "none"),
            "evidence_sources": result.get("evidence_sources", []),
            "sender_authenticity": result.get("sender_authenticity", "not_assessed"),
            "timestamp": result.get("timestamp"),
        })


def main() -> None:
    st.set_page_config(page_title="Digital Kavach", page_icon="🛡️",
                       layout="wide", initial_sidebar_state="expanded")
    st.markdown("""
    <style>
      .block-container {padding-top: 2rem; padding-bottom: 3rem; max-width: 1250px;}
      [data-testid="stMetric"] {background: rgba(128,128,128,.08); padding: 14px; border-radius: 12px;}
      .dk-subtitle {color: var(--text-color); opacity: .72; margin-top: -12px;}
    </style>
    """, unsafe_allow_html=True)
    st.title("🛡️ Digital Kavach")
    st.markdown('<p class="dk-subtitle">Offline-first scam and phishing analysis • Local Python engine • No paid AI API</p>',
                unsafe_allow_html=True)

    if os.environ.get("DK_UI_TOKEN", ""):
        st.sidebar.header("Access")
        _token = st.sidebar.text_input("Access token", type="password",
                                       help="Required because DK_UI_TOKEN is set.")
        if not is_ui_authorized(_token):
            st.error("A valid access token is required to use this UI.")
            st.stop()

    with st.sidebar:
        st.header("Scanner")
        scan_type = st.selectbox("Analysis type", ["auto", "message", "url", "qr"],
                                 format_func=lambda x: x.upper())
        st.caption("Auto detects a plain URL or analyses other content as a message.")
        sender = st.text_input("Sender (optional)", placeholder="e.g. BANK or unknown number")
        st.divider()
        st.caption("Privacy: this UI disables prediction-log writes. Submitted text and audio are processed locally by the detector; nothing is uploaded.")

    scan_tab, voice_tab, status_tab, about_tab = st.tabs(
        ["🔍 Scan", "🎙️ Voice / call recording", "📊 System status", "ℹ️ About"])
    with scan_tab:
        st.subheader("Check a suspicious message or link")
        value = st.text_area(
            "Paste message, email, URL or QR payload",
            height=190,
            max_chars=UI_MAX_INPUT_CHARS,
            placeholder="Example: Your bank account will be blocked. Verify immediately at https://example.com",
            help="Do not paste passwords, OTPs, PINs or other secrets.",
        )
        left, right = st.columns([1, 4])
        with left:
            scan_clicked = st.button("Analyse safely", type="primary", use_container_width=True)
        with right:
            st.caption("Submitted URLs are analysed by the local engine; the UI does not open them.")
        if scan_clicked:
            if not value.strip():
                st.warning("Enter a message, URL or QR payload first.")
            else:
                try:
                    with st.spinner("Analysing with local detection rules and available models…"):
                        st.session_state["dk_last_result"] = scan_input(value, scan_type, sender)
                    st.session_state["dk_last_input_type"] = scan_type
                except (TypeError, ValueError) as exc:
                    st.error(str(exc))
                except Exception as exc:  # noqa: BLE001
                    st.error(f"Analysis could not complete ({type(exc).__name__}). Treat the input as unverified.")
        previous = st.session_state.get("dk_last_result")
        if previous:
            st.divider()
            render_result(previous)


    with voice_tab:
        st.subheader("Check a suspicious call recording or voice message")
        st.caption(
            "The recording is transcribed on this machine by TinyASR and the transcript is "
            "graded with the same explainable rules as a text message. The audio never leaves "
            "this device and is not written to the prediction log."
        )
        asr_status = None
        try:
            asr_status = get_asr_transcriber().status()
        except Exception as exc:  # noqa: BLE001 - the tab must stay usable
            st.error(f"Voice scanning could not initialise ({type(exc).__name__}).")
        if asr_status is not None and not asr_status.available:
            render_asr_setup(asr_status)
        elif asr_status is not None:
            options = voice_language_options(asr_status)
            lang_col, beam_col = st.columns([3, 2])
            with lang_col:
                language = st.selectbox(
                    "Spoken language",
                    options=options,
                    format_func=lambda option: option[1],
                    key="dk_voice_language",
                    help="Auto-detection uses tinylid; pick the language manually when the "
                         "speaker mixes languages (for example Hinglish).",
                )
            with beam_col:
                st.caption("Language must be one of the installed packs. "
                           "Download more with `scripts/fetch_tinyasr_models.py`.")
            upload = st.file_uploader(
                "Upload a call recording or voice message",
                type=AUDIO_TYPES,
                key="dk_voice_upload",
                help=f"Up to {UI_MAX_AUDIO_MB} MB and "
                     f"{get_asr_transcriber().max_seconds} seconds. WAV is decoded with the "
                     "standard library; MP3/M4A/OGG need ffmpeg or the optional soundfile package.",
            )
            too_large = False
            if upload is not None:
                size_mb = upload.size / (1024 * 1024)
                too_large = size_mb > UI_MAX_AUDIO_MB
                st.caption(f"{upload.name} · {size_mb:.2f} MB")
                if too_large:
                    st.error(f"File exceeds the {UI_MAX_AUDIO_MB} MB limit. Trim the recording.")
            run = st.button("Transcribe and analyse", type="primary",
                            disabled=upload is None or too_large, use_container_width=False)
            if run and upload is not None:
                bar = st.progress(0.0, text="Transcribing locally…")

                def _progress(value: float, _bar=bar) -> None:
                    _bar.progress(min(1.0, max(0.0, float(value))),
                                  text=f"Transcribing locally… {value * 100:.0f}%")

                try:
                    report = scan_audio_input(upload.getvalue(), upload.name, language[0])
                    st.session_state["dk_voice_result"] = report
                    st.session_state["dk_voice_file"] = upload.name
                except Exception as exc:  # noqa: BLE001 - never crash the page
                    st.error(f"Voice analysis could not complete ({type(exc).__name__}). "
                             "Treat the recording as unverified.")
                finally:
                    bar.empty()
            previous_voice = st.session_state.get("dk_voice_result")
            if previous_voice:
                st.divider()
                if st.session_state.get("dk_voice_file"):
                    st.caption(f"Result for `{st.session_state['dk_voice_file']}`")
                render_voice_result(previous_voice)
            st.caption(
                "A transcript cannot certify that a call was genuine: scammers read from scripts "
                "and speech-to-text makes mistakes. Verify money or credential requests through "
                "the organisation's official app or number."
            )

    with status_tab:
        st.subheader("Local engine status")
        if st.button("Refresh status"):
            st.cache_data.clear()
        try:
            status = get_runtime_status()
            a, b = st.columns(2)
            a.metric("Loaded detector", "Ready")
            b.metric("Prediction logging", "Disabled in this UI")
            st.write(f"**Database:** {status['database_status']}")
            if status["database_counts"]:
                st.dataframe([{"table": key, "records": value}
                              for key, value in status["database_counts"].items()],
                             use_container_width=True, hide_index=True)
            st.markdown("**Model artifacts found**")
            if status["models"]:
                st.dataframe(status["models"], use_container_width=True, hide_index=True)
            else:
                st.info("No saved .joblib model artifacts found. Rule and knowledge-base detection remains available.")
            st.markdown("**Voice scanning (TinyASR, optional)**")
            try:
                voice_status = get_asr_transcriber().status()
                voice_cols = st.columns(3)
                voice_cols[0].metric("Voice scans",
                                     "Ready" if voice_status.available else "Not installed")
                voice_cols[1].metric("Library version",
                                     voice_status.lib_version or "—")
                voice_cols[2].metric("Speech packs", len(voice_status.installed_packs))
                if voice_status.available:
                    installed = [row for row in voice_status.languages if row["installed"]]
                    st.dataframe([{"language": row["name"], "pack": row["pack"],
                                   "pack_version": row["pack_version"]}
                                  for row in installed],
                                 use_container_width=True, hide_index=True)
                    st.caption(f"Model cache: `{voice_status.models_dir}`")
                else:
                    for reason in voice_status.reasons:
                        st.caption(f"- {reason}")
                    st.caption("Install steps are in the Voice tab and docs/TINYASR_VOICE_SCAMS.md.")
            except Exception as exc:  # noqa: BLE001
                st.caption(f"Voice status unavailable ({type(exc).__name__}).")
        except Exception as exc:  # noqa: BLE001
            st.warning(f"Some status information is unavailable ({type(exc).__name__}).")

    with about_tab:
        st.subheader("What this tool does")
        st.markdown("""
        - Analyses suspicious messages, embedded links, URLs, domains and QR payloads.
        - Optionally transcribes call recordings and voice messages locally with TinyASR
          (~30 MB on-device model, Apache-2.0) and grades the transcript.
        - Combines explainable detection rules, offline threat intelligence and available locally trained models.
        - Shows evidence and a recommended next step instead of only returning a label.
        - Runs locally; it does not require a paid AI service.
        - Never certifies a recording as safe: a machine transcript is not proof of legitimacy.
        
        **Important:** Digital Kavach is an assistive screening tool, not a guarantee that a message or website is safe. A safe-sufficient, unverified or insufficient-evidence result is not proof of legitimacy. Verify financial requests using the organisation's official app or trusted phone number.
        
        If money has been lost to cyber fraud in India, contact your bank immediately and call **1930** or report at [cybercrime.gov.in](https://cybercrime.gov.in).
        """)
        st.code("streamlit run app.py", language="powershell")


if __name__ == "__main__":
    main()
