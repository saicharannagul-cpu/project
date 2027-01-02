"""Tests for the optional TinyASR voice-scan pipeline.

The native library and the ~30 MB speech packs are not part of the repository,
so these tests cover everything that must work without them: model resolution,
download/atomicity, audio normalisation, status reporting, the transcript ->
verdict hand-off, and the "never report safety from a broken transcript" rules.
"""
from __future__ import annotations

import gzip
import io
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from detection.asr import audio as asr_audio  # noqa: E402
from detection.asr import model_registry as registry_mod  # noqa: E402
from detection.asr import tinyasr_binding as binding  # noqa: E402
from detection.asr.transcriber import (  # noqa: E402
    TRANSCRIPT_FAILED, TRANSCRIPT_NO_SPEECH, TRANSCRIPT_OK, TRANSCRIPT_UNAVAILABLE,
    TinyASRTranscriber, Transcript,
)
from detection.voice_detector import (  # noqa: E402
    ASR_SAFE_VERDICT_POLICY, scan_audio,
)

MODELS_JSON = [
    {"languages": ["tinylid"], "model": "https://huggingface.co/x/models/tinylid.bin.gz", "version": 10},
    {"languages": ["tinypar"], "model": "https://huggingface.co/x/models/tinypar.tpar.gz", "version": 10},
    {"languages": ["silero-vad"], "model": "https://huggingface.co/x/models/silero_vad.onnx.gz", "version": 10},
    {"languages": ["hi", "hi-Deva", "mr", "mr-Deva", "ur"],
     "model": "https://huggingface.co/x/models/hi-mr-ur.tzf.gz", "version": 10},
    {"languages": ["en", "ru", "uk"],
     "model": "https://huggingface.co/x/models/en-ru-uk.tzf.gz", "version": 10},
    {"languages": ["ta", "te", "kn", "ml"],
     "model": "https://huggingface.co/x/models/ta-te-kn-ml.tzf.gz", "version": 11},
]


# --------------------------------------------------------------------- resolve
def test_resolve_version_rule_matches_upstream_example():
    """A pack newer than the library is ignored for each code independently."""
    entries = registry_mod.parse_models_json(MODELS_JSON)
    best_v10 = registry_mod.resolve(entries, 10)
    assert set(best_v10) >= {"hi", "mr", "ur", "en", "ru", "uk", "tinylid", "silero-vad"}
    assert "ta" not in best_v10  # version 11 pack is invisible to a version-10 library

    best_v11 = registry_mod.resolve(entries, 11)
    assert best_v11["ta"]["version"] == 11
    assert best_v11["en"]["version"] == 10  # older packs still resolve


def test_resolve_normalises_case_and_underscores():
    entries = registry_mod.parse_models_json([
        {"languages": ["HI_Deva", "Mr"], "model": "https://huggingface.co/x/a.tzf.gz", "version": 10},
    ])
    best = registry_mod.resolve(entries, 10)
    assert "hi-deva" in best and "mr" in best
    assert best["mr"]["code"] == "Mr"  # original spelling is preserved for the library


def test_resolve_tie_keeps_first_entry_in_file_order():
    entries = registry_mod.parse_models_json([
        {"languages": ["en"], "model": "https://huggingface.co/x/first.tzf.gz", "version": 10},
        {"languages": ["en"], "model": "https://huggingface.co/x/second.tzf.gz", "version": 10},
    ])
    assert registry_mod.resolve(entries, 10)["en"]["model"].endswith("first.tzf.gz")


def test_parse_models_json_rejects_malformed_payloads():
    with pytest.raises(registry_mod.ModelRegistryError):
        registry_mod.parse_models_json({"languages": []})
    with pytest.raises(registry_mod.ModelRegistryError):
        registry_mod.parse_models_json([{"languages": [], "model": "https://x/y.gz", "version": 1}])
    with pytest.raises(registry_mod.ModelRegistryError):
        registry_mod.parse_models_json([{"languages": ["en"], "model": "https://x/y.gz",
                                         "version": "ten"}])


def test_group_languages_is_india_first_and_one_row_per_base():
    best = registry_mod.resolve(registry_mod.parse_models_json(MODELS_JSON), 11)
    rows = registry_mod.group_languages(best)
    bases = [row["code"] for row in rows]
    assert "tinylid" not in bases and "silero-vad" not in bases
    assert bases[:4] == ["hi", "mr", "en", "ta"]      # India-first ordering
    hindi = next(row for row in rows if row["code"] == "hi")
    assert hindi["variants"] == ["hi", "hi-deva"]      # default variant first
    assert hindi["name"] == "Hindi"


def test_display_name_reads_variants():
    assert registry_mod.display_name("hi-Deva") == "Hindi (Devanagari)"
    assert registry_mod.display_name("mr") == "Marathi"
    assert registry_mod.display_name("xx") == "xx"


# -------------------------------------------------------------------- download
def test_model_url_allowlist_rejects_plain_http_and_foreign_hosts():
    with pytest.raises(registry_mod.ModelRegistryError):
        registry_mod._checked_model_url("http://huggingface.co/x.tzf.gz")
    with pytest.raises(registry_mod.ModelRegistryError):
        registry_mod._checked_model_url("https://evil.example/x.tzf.gz")
    assert registry_mod._checked_model_url("https://huggingface.co/x.tzf.gz")


def test_download_unpacks_atomically_and_records_manifest(tmp_path, monkeypatch):
    payload = b"TZF-payload-bytes"
    archive = gzip.compress(payload)

    class FakeResponse(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(registry_mod.urllib.request, "urlopen",
                        lambda *a, **k: FakeResponse(archive))
    registry = registry_mod.ModelRegistry(tmp_path)
    entry = registry_mod.parse_models_json([MODELS_JSON[3]])[0]
    path = registry.download(entry)

    assert path == tmp_path / "models" / "hi-mr-ur.tzf"
    assert path.read_bytes() == payload
    manifest = registry.manifest()
    assert manifest["hi-mr-ur.tzf"]["version"] == 10
    assert manifest["hi-mr-ur.tzf"]["bytes"] == len(payload)
    assert len(manifest["hi-mr-ur.tzf"]["sha256"]) == 64
    assert not list((tmp_path / "models").glob("*.tmp"))
    # A second call is a no-op that returns the same path.
    assert registry.download(entry) == path


def test_download_rejects_oversized_files_and_leaves_no_partial_model(tmp_path, monkeypatch):
    archive = gzip.compress(b"x" * 4096)

    class FakeResponse(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(registry_mod.urllib.request, "urlopen",
                        lambda *a, **k: FakeResponse(archive))
    registry = registry_mod.ModelRegistry(tmp_path)
    entry = registry_mod.parse_models_json([MODELS_JSON[3]])[0]
    with pytest.raises(registry_mod.ModelRegistryError):
        registry.download(entry, max_bytes=10)
    assert not (tmp_path / "models" / "hi-mr-ur.tzf").exists()
    assert registry.manifest() == {}


def test_entries_cache_only_never_hits_network(tmp_path, monkeypatch):
    registry = registry_mod.ModelRegistry(tmp_path)
    monkeypatch.setattr(registry_mod.urllib.request, "urlopen",
                        lambda *a, **k: pytest.fail("network must not be used"))
    with pytest.raises(registry_mod.ModelRegistryError):
        registry.entries(allow_network=False)
    (tmp_path / "models.json").write_text(json.dumps(MODELS_JSON), encoding="utf-8")
    assert len(registry.entries(allow_network=False)) == len(MODELS_JSON)


def test_installed_models_and_helper_lookup(tmp_path):
    models = tmp_path / "models"
    models.mkdir(parents=True)
    (models / "hi-mr-ur.tzf").write_bytes(b"pack")
    (models / "silero_vad.onnx").write_bytes(b"vad")
    (tmp_path / "manifest.json").write_text(json.dumps({
        "hi-mr-ur.tzf": {"url": "https://huggingface.co/x.tzf.gz", "version": 10,
                         "sha256": "0" * 64, "bytes": 4},
    }), encoding="utf-8")
    registry = registry_mod.ModelRegistry(tmp_path)
    installed = registry.installed()
    assert installed["hi-mr-ur"].version == 10
    assert installed["silero_vad"].version == 0  # unrecorded file still usable
    assert registry.helper_path("silero-vad").name == "silero_vad.onnx"
    assert registry.helper_path("tinylid") is None


# ----------------------------------------------------------------------- audio
def _tone(seconds: float = 1.0, rate: int = 16_000):
    import numpy as np
    t = np.arange(int(seconds * rate)) / rate
    return (0.2 * np.sin(2 * np.pi * 220 * t)).astype("float32")


def test_wav_decode_downmixes_and_resamples_to_16k():
    import numpy as np
    decoded = asr_audio.decode_audio_bytes(
        asr_audio.stereo_wav_container(_tone(0.5, 44_100), 44_100), filename="call.wav")
    assert decoded.source_sample_rate == 44_100
    assert decoded.source_channels == 2
    assert decoded.samples.ndim == 1
    assert abs(decoded.duration_s - 0.5) < 0.01
    assert np.isfinite(decoded.samples).all()
    assert abs(float(np.abs(decoded.samples).max())) <= 1.0
    assert any("downmixed" in note for note in decoded.notes)


def test_audio_caps_reject_oversized_and_overlong_recordings():
    payload = asr_audio.wav_container(_tone(0.1))
    with pytest.raises(asr_audio.AudioError, match="upload cap"):
        asr_audio.decode_audio_bytes(payload, max_bytes=10)
    with pytest.raises(asr_audio.AudioError, match="scan limit"):
        asr_audio.decode_audio_bytes(payload, max_seconds=0)
    with pytest.raises(asr_audio.AudioError, match="empty"):
        asr_audio.decode_audio_bytes(b"")


def test_unsupported_container_message_is_actionable():
    with pytest.raises(asr_audio.AudioError) as info:
        asr_audio.decode_audio_bytes(b"ID3-not-really-audio" * 10, filename="voice.mp3")
    assert "soundfile" in str(info.value) or "ffmpeg" in str(info.value)


def test_24bit_pcm_is_decoded_without_losing_scale():
    import struct
    import wave
    frames = int(16_000 * 0.2)
    samples = [int(0.5 * 8388607) for _ in range(frames)]
    raw = b"".join(struct.pack("<i", value)[:3] for value in samples)
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(3)
        wav.setframerate(16_000)
        wav.writeframes(raw)
    decoded = asr_audio.decode_audio_bytes(buffer.getvalue(), filename="24bit.wav")
    assert 0.4 < float(decoded.samples.max()) < 0.6


def test_decode_audio_file_missing_path():
    with pytest.raises(asr_audio.AudioError, match="not found"):
        asr_audio.decode_audio_file(Path("/nonexistent/call.wav"))


# -------------------------------------------------------------------- binding
def test_library_candidates_honour_explicit_path(tmp_path):
    fake = tmp_path / "libtinyasr.so"
    fake.write_bytes(b"not a real library")
    assert binding.find_library(str(fake)) == fake
    assert binding.find_library(str(tmp_path / "missing.so")) is None


def test_missing_library_raises_actionable_error():
    with pytest.raises(binding.TinyASRUnavailable) as info:
        binding.TinyASRLibrary(Path("/nonexistent/libtinyasr.so"))
    assert "cargo build --release --features c-api" in str(info.value)


def test_words_to_text_joins_and_keeps_paragraph_breaks():
    words = [{"text": "Your"}, {"text": "KYC"}, {"text": "is"}, {"text": "expiring."},
             {"text": "\n"}, {"text": "Share"}, {"text": "the"}, {"text": "OTP."}]
    assert binding.words_to_text(words) == "Your KYC is expiring.\nShare the OTP."


def test_parse_words_rejects_malformed_payload():
    with pytest.raises(binding.TinyASRError):
        binding._parse_words(b"{not json")
    assert binding._parse_words(None) == []
    parsed = binding._parse_words(b'[{"text":"hi","start":0,"end":0.4}]')
    assert parsed[0].text == "hi" and parsed[0].end == 0.4


# --------------------------------------------------------------------- status
def _write_cache(root: Path, *, pack: bool = True, vad: bool = True, tinylid: bool = True) -> None:
    (root / "models.json").write_text(json.dumps(MODELS_JSON), encoding="utf-8")
    models = root / "models"
    models.mkdir(parents=True, exist_ok=True)
    if pack:
        (models / "hi-mr-ur.tzf").write_bytes(b"pack")
    if vad:
        (models / "silero_vad.onnx").write_bytes(b"vad")
    if tinylid:
        (models / "tinylid.bin").write_bytes(b"lid")
    (root / "manifest.json").write_text(json.dumps({
        "hi-mr-ur.tzf": {"url": "https://huggingface.co/x.tzf.gz", "version": 10},
        "silero_vad.onnx": {"url": "https://huggingface.co/x.onnx.gz", "version": 10},
        "tinylid.bin": {"url": "https://huggingface.co/x.bin.gz", "version": 10},
    }), encoding="utf-8")


def test_status_without_library_explains_the_install(tmp_path, monkeypatch):
    monkeypatch.setenv("DK_TINYASR_LIB", "")
    transcriber = TinyASRTranscriber(root=tmp_path)
    status = transcriber.status()
    assert status.available is False
    assert any("libtinyasr not found" in reason for reason in status.reasons)
    assert "cargo build" in status.build_hint


def test_status_reports_languages_when_models_are_installed(tmp_path, monkeypatch):
    _write_cache(tmp_path)
    fake_library = SimpleNamespace(version=10, path=tmp_path / "libtinyasr.so")
    monkeypatch.setattr(TinyASRTranscriber, "library",
                        property(lambda self: fake_library))
    status = TinyASRTranscriber(root=tmp_path).status()
    assert status.available is True
    assert status.lib_version == 10
    assert "hi-mr-ur.tzf" in status.installed_packs
    hindi = next(row for row in status.languages if row["code"] == "hi")
    assert hindi["installed"] is True and hindi["variants"][0] == "hi"
    assert "silero_vad" in status.helpers_installed


def test_status_is_unavailable_without_vad(tmp_path, monkeypatch):
    _write_cache(tmp_path, vad=False)
    monkeypatch.setattr(TinyASRTranscriber, "library",
                        property(lambda self: SimpleNamespace(version=10, path=tmp_path)))
    status = TinyASRTranscriber(root=tmp_path).status()
    assert status.available is False
    assert any("Silero VAD" in reason for reason in status.reasons)


# ---------------------------------------------------------------- voice scan
class FakeTranscriber:
    """Stands in for the native pipeline so verdict rules can be tested."""

    def __init__(self, transcript: Transcript, *, available: bool = True,
                 decode: object | None = None):
        self.transcript = transcript
        self.available = available
        self.decode = decode
        self.closed = False
        self.seen: list[dict] = []

    def status(self):
        from detection.asr.transcriber import ASRStatus
        return ASRStatus(available=self.available,
                         reasons=[] if self.available else ["libtinyasr not found"],
                         lib_version=10 if self.available else None,
                         models_dir="/tmp/tinyasr/models")

    def decode_and_transcribe(self, data, *, filename="", language=None, beam=0, progress=None):
        self.seen.append({"bytes": len(data), "filename": filename, "language": language})
        return self.decode, self.transcript

    def close(self):
        self.closed = True


class FakeEngine:
    def __init__(self, verdict: str = "SUSPICIOUS", score: float = 55.0):
        self.calls: list[str] = []
        self.verdict = verdict
        self.score = score

    def scan_message(self, text):
        self.calls.append(text)
        from detection.risk_engine import ACTIONS
        return SimpleNamespace(as_dict=lambda: {
            "verdict": self.verdict, "risk_score": self.score, "confidence": 0.7,
            "explanation": "matched KYC/Otp wording", "dimensions": {"message_content_risk": 55.0},
            "matched_indicators": [], "evidence_sources": ["rules"],
            "recommended_action": ACTIONS.get(self.verdict, "verify"),
            "input_type": "message",
        })


def _ok_transcript(text: str = "Your KYC will expire, share the OTP now.") -> Transcript:
    return Transcript(status=TRANSCRIPT_OK, text=text,
                      words=[{"text": text, "start": 0.0, "end": 1.0}],
                      language="hi", language_name="Hindi", language_probability=0.91,
                      language_auto=True, pack="hi-mr-ur.tzf", library_version=10,
                      duration_s=4.2, elapsed_s=0.4)


def test_scan_audio_grades_the_transcript(monkeypatch):
    engine = FakeEngine()
    transcriber = FakeTranscriber(_ok_transcript())
    report = scan_audio(engine, b"RIFF....", filename="call.wav", language="hi",
                        transcriber=transcriber)
    assert engine.calls == ["Your KYC will expire, share the OTP now."]
    assert report["verdict"] == "SUSPICIOUS"
    assert report["risk_score"] == 55.0
    assert report["transcript_derived"] is True
    assert report["asr"]["status"] == TRANSCRIPT_OK
    assert transcriber.seen[0]["language"] == "hi"
    assert transcriber.closed is False  # caller-owned transcriber stays open


def test_scan_audio_withholds_a_safe_verdict_for_machine_transcripts():
    engine = FakeEngine(verdict="SAFE_WITH_SUFFICIENT_EVIDENCE", score=5.0)
    report = scan_audio(engine, b"RIFF....", filename="voicemail.wav",
                        transcriber=FakeTranscriber(_ok_transcript("This is your bank.")))
    assert report["verdict"] == "UNVERIFIED"
    adjustment = report["risk"]["asr_adjustment"]
    assert adjustment["policy"] == ASR_SAFE_VERDICT_POLICY
    assert adjustment["original_verdict"] == "SAFE_WITH_SUFFICIENT_EVIDENCE"
    assert "UNVERIFIED" in report["risk"]["explanation"]
    assert report["risk_score"] == 5.0  # evidence is preserved, not rewritten


def test_scan_audio_never_scans_when_asr_is_unavailable():
    engine = FakeEngine()
    report = scan_audio(engine, b"RIFF....", transcriber=FakeTranscriber(
        Transcript(status=TRANSCRIPT_UNAVAILABLE), available=False))
    assert engine.calls == []
    assert report["verdict"] is None and report["risk"] is None
    assert report["asr"]["status"] == TRANSCRIPT_UNAVAILABLE
    assert report["asr"]["setup"]  # actionable install steps
    assert "not found" in report["asr"]["error"]


@pytest.mark.parametrize("status", [TRANSCRIPT_NO_SPEECH, TRANSCRIPT_FAILED])
def test_scan_audio_without_text_produces_no_verdict(status):
    engine = FakeEngine()
    report = scan_audio(engine, b"RIFF....", transcriber=FakeTranscriber(
        Transcript(status=status, error="decoder said no" if status == TRANSCRIPT_FAILED else "")))
    assert engine.calls == []
    assert report["verdict"] is None
    assert report["asr"]["error"]
    if status == TRANSCRIPT_NO_SPEECH:
        assert "NOT analysed" in report["asr"]["error"]


def test_scan_audio_closes_a_transcriber_it_created(monkeypatch):
    created = FakeTranscriber(_ok_transcript())
    monkeypatch.setattr("detection.voice_detector.TinyASRTranscriber", lambda: created)
    scan_audio(FakeEngine(), b"RIFF....")
    assert created.closed is True


def test_scan_audio_reports_setup_when_transcriber_raises(monkeypatch):
    monkeypatch.setattr("detection.voice_detector.TinyASRTranscriber",
                        lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        scan_audio(FakeEngine(), b"RIFF....")


# ------------------------------------------------------------- fetch planning
def test_plan_downloads_dedupes_packs_and_adds_helpers():
    from scripts.fetch_tinyasr_models import plan_downloads
    entries = registry_mod.parse_models_json(MODELS_JSON)
    planned = plan_downloads(entries, 10, ["hi", "mr-Deva", "en"])
    names = [registry_mod.entry_filename(entry) for entry in planned]
    assert names[0] == "hi-mr-ur.tzf"      # one pack serves hi + mr
    assert names[1] == "en-ru-uk.tzf"
    assert "silero_vad.onnx" in names and "tinylid.bin" in names
    assert len(names) == len(set(names))


def test_plan_downloads_rejects_languages_newer_than_the_library():
    from scripts.fetch_tinyasr_models import plan_downloads
    entries = registry_mod.parse_models_json(MODELS_JSON)
    with pytest.raises(registry_mod.ModelRegistryError):
        plan_downloads(entries, 10, ["ta"])   # ta pack is version 11


def test_fetch_script_dry_run_with_cached_models_json(tmp_path, capsys):
    from scripts.fetch_tinyasr_models import main
    (tmp_path / "models.json").write_text(json.dumps(MODELS_JSON), encoding="utf-8")
    code = main(["--root", str(tmp_path), "--languages", "hi,en", "--offline",
                 "--dry-run", "--lib-version", "10"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["library_version"] == 10
    assert {item["file"] for item in payload["downloaded"]} == {
        "hi-mr-ur.tzf", "en-ru-uk.tzf", "silero_vad.onnx", "tinylid.bin", "tinypar.tpar"}


# ----------------------------------------------------------------------- CLI
def test_voice_cli_reports_unavailable_asr_without_a_verdict(tmp_path):
    wav = tmp_path / "call.wav"
    wav.write_bytes(asr_audio.wav_container(_tone(0.2)))
    env = {**dict(), "DK_TINYASR_LIB": "", "PATH": "/usr/bin:/bin"}
    completed = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "voice", "--input", str(wav), "--no-log"],
        capture_output=True, text=True, cwd=ROOT, env=env, timeout=120)
    assert completed.returncode == 3, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["input_type"] == "audio"
    assert payload["verdict"] is None
    assert payload["asr"]["status"] == TRANSCRIPT_UNAVAILABLE


def test_voice_cli_rejects_a_missing_file(tmp_path):
    completed = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "voice", "--input",
         str(tmp_path / "absent.wav"), "--no-log"],
        capture_output=True, text=True, cwd=ROOT, timeout=120)
    assert completed.returncode == 2
    assert "not found" in completed.stderr


# ----------------------------------------------------------------- streamlit
def test_app_voice_helpers_pass_audio_to_the_transcriber(monkeypatch):
    import app
    engine = FakeEngine()
    transcriber = FakeTranscriber(_ok_transcript())
    monkeypatch.setattr(app, "get_engine", lambda: engine)
    monkeypatch.setattr(app, "get_asr_transcriber", lambda: transcriber)
    report = app.scan_audio_input(b"RIFF....", "call.wav", "hi")
    assert report["verdict"] == "SUSPICIOUS"
    assert transcriber.seen[0] == {"bytes": 8, "filename": "call.wav", "language": "hi"}


def test_app_language_options_list_auto_first(tmp_path, monkeypatch):
    import app
    _write_cache(tmp_path)
    monkeypatch.setattr(TinyASRTranscriber, "library",
                        property(lambda self: SimpleNamespace(version=10, path=tmp_path)))
    status = TinyASRTranscriber(root=tmp_path).status()
    options = app.voice_language_options(status)
    assert options[0][0] == "auto"
    assert ("hi", "Hindi") in options
    assert all(code != "ta" for code, _ in options)   # pack not installed


# ------------------------------------------------------- transcriber happy path
class FakeLibrary:
    """Minimal stand-in for TinyASRLibrary: records the language it was given."""

    def __init__(self, words, version: int = 10):
        self.version = version
        self.path = Path("/tmp/libtinyasr.so")
        self.words = words
        self.calls: list[dict] = []

    def transcribe(self, models, samples, language, *, beam=0, progress=None):
        self.calls.append({"language": language, "samples": len(samples), "beam": beam})
        if progress:
            progress(1.0)
        return self.words, len(samples) / 16_000.0


def _prepared_transcriber(tmp_path, monkeypatch, words, *, lid=None):
    """Transcriber wired to a fake native library and an installed hi pack."""
    _write_cache(tmp_path)
    library = FakeLibrary(words)
    monkeypatch.setattr(TinyASRTranscriber, "library", property(lambda self: library))
    monkeypatch.setattr(TinyASRTranscriber, "_models_for", lambda self, *a, **k: object())
    monkeypatch.setattr(TinyASRTranscriber, "_language_identifier", lambda self: lid)
    transcriber = TinyASRTranscriber(root=tmp_path)
    return transcriber, library


def _spoken_hindi():
    import numpy as np
    return np.zeros(16_000, dtype="float32")


def test_transcribe_uses_explicit_language_and_returns_word_timings(tmp_path, monkeypatch):
    words = [binding.Word("aapka", 0.0, 0.4), binding.Word("OTP", 0.4, 0.9),
             binding.Word("share", 0.9, 1.3), binding.Word("kijiye", 1.3, 1.8)]
    transcriber, library = _prepared_transcriber(tmp_path, monkeypatch, words)
    transcript = transcriber.transcribe(_spoken_hindi(), duration_s=1.0, language="hi")
    assert transcript.status == TRANSCRIPT_OK
    assert transcript.text == "aapka OTP share kijiye"
    assert library.calls[0]["language"] == "hi"
    assert transcript.language_auto is False
    assert transcript.language_name == "Hindi"
    assert len(transcript.words) == 4 and transcript.words[0]["text"] == "aapka"
    assert transcript.library_version == 10


def test_transcribe_auto_mode_falls_back_when_tinylid_is_missing(tmp_path, monkeypatch):
    transcriber, library = _prepared_transcriber(
        tmp_path, monkeypatch, [binding.Word("hello", 0.0, 0.5)])
    transcript = transcriber.transcribe(_spoken_hindi(), duration_s=1.0, language="auto")
    assert transcript.status == TRANSCRIPT_OK
    assert transcript.language == "hi"            # first installed Indian language
    assert transcript.language_auto is True
    assert any("detection unavailable" in note for note in transcript.notes)
    assert library.calls[0]["language"] == "hi"


class FakeLid:
    def __init__(self, code: str, probability: float):
        self.code = code
        self.probability = probability

    def detect(self, samples, candidates):
        return self.code, self.probability

    def close(self):
        pass


def test_transcribe_auto_mode_accepts_a_confident_detection(tmp_path, monkeypatch):
    words = [binding.Word("hello", 0.0, 0.5)]
    transcriber, library = _prepared_transcriber(tmp_path, monkeypatch, words,
                                                 lid=FakeLid("hi", 0.93))
    transcript = transcriber.transcribe(_spoken_hindi(), duration_s=1.0)
    assert transcript.language == "hi" and transcript.language_auto is True
    assert transcript.language_probability == pytest.approx(0.93)
    assert any("detected" in note for note in transcript.notes)


def test_transcribe_rejects_an_unsupported_language(tmp_path, monkeypatch):
    transcriber, _ = _prepared_transcriber(tmp_path, monkeypatch, [])
    transcript = transcriber.transcribe(_spoken_hindi(), duration_s=1.0, language="ta")
    assert transcript.status == TRANSCRIPT_UNAVAILABLE
    assert "not installed" in transcript.error


def test_transcribe_without_speech_reports_no_speech(tmp_path, monkeypatch):
    transcriber, _ = _prepared_transcriber(tmp_path, monkeypatch, [])
    transcript = transcriber.transcribe(_spoken_hindi(), duration_s=1.0, language="hi")
    assert transcript.status == TRANSCRIPT_NO_SPEECH
    assert transcript.text == ""
    assert transcript.ok is False


def test_decode_and_transcribe_rejects_bad_audio_without_raising(tmp_path, monkeypatch):
    transcriber, _ = _prepared_transcriber(tmp_path, monkeypatch, [])
    decoded, transcript = transcriber.decode_and_transcribe(b"", filename="empty.wav")
    assert decoded is None
    assert transcript.status == TRANSCRIPT_FAILED
    assert "empty" in transcript.error
