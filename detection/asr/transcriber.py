"""High-level on-device transcription for Digital Kavach (TinyASR + tinylid).

The transcriber owns three things the low-level binding should not:

* **Policy** - which language pack to load, whether to auto-detect the spoken
  language with tinylid, and when a detection is too weak to trust (the
  upstream guidance is to accept a guess only from 0.4 probability and to fall
  back to the user's choice / the first candidate otherwise).
* **Resources** - the ``tinyasr_models`` handle costs ~120 MiB of RAM and takes
  a moment to load, so it is cached per pack and freed on eviction.
* **Failure semantics** - every failure becomes a :class:`Transcript` with a
  status and a human-readable reason. Audio analysis NEVER raises into the UI
  and never degrades into "looks safe".

Everything runs in-process on the local machine. The only network access is the
explicit model download performed by ``scripts/fetch_tinyasr_models.py`` (or by
this class when ``allow_network=True`` is passed on purpose).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from detection.asr.audio import (
    DEFAULT_MAX_BYTES, DEFAULT_MAX_SECONDS, AudioError, DecodedAudio,
    decode_audio_bytes,
)
from detection.asr.model_registry import (
    HELPER_CODES, INDIA_LANGUAGE_ORDER, ModelRegistry, ModelRegistryError,
    base_language, display_name, entry_filename, group_languages, normalize_code, resolve,
)
from detection.asr.tinyasr_binding import (
    BUILD_HINT, Models, TinyASRError, TinyASRLibrary, TinyASRUnavailable,
    find_library, words_to_text,
)

#: Languages offered first in the UI when auto-detection is unwanted.
PREFERRED_LANGUAGES = INDIA_LANGUAGE_ORDER

#: Upstream guidance: accept an auto-detected language from this probability.
MIN_DETECTION_PROBABILITY = 0.4

#: Whole-file second pass beam width (0 = library default, 4).
DEFAULT_BEAM = 0

TRANSCRIPT_OK = "ok"
TRANSCRIPT_NO_SPEECH = "no_speech"
TRANSCRIPT_UNAVAILABLE = "unavailable"
TRANSCRIPT_FAILED = "failed"


@dataclass
class Transcript:
    """Result of one transcription attempt, successes and failures alike."""

    status: str
    text: str = ""
    words: list[dict[str, Any]] = field(default_factory=list)
    language: str = ""
    language_name: str = ""
    language_probability: float = 0.0
    language_auto: bool = False
    pack: str = ""
    library_version: int | None = None
    duration_s: float = 0.0
    elapsed_s: float = 0.0
    real_time_factor: float | None = None
    beam: int = DEFAULT_BEAM
    notes: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.status == TRANSCRIPT_OK and bool(self.text.strip())

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "text": self.text,
            "word_count": len(self.words),
            "words": self.words,
            "language": self.language,
            "language_name": self.language_name,
            "language_auto_detected": self.language_auto,
            "language_probability": round(self.language_probability, 3),
            "model_pack": self.pack,
            "library_version": self.library_version,
            "audio_duration_s": round(self.duration_s, 3),
            "elapsed_s": round(self.elapsed_s, 3),
            "real_time_factor": (round(self.real_time_factor, 2)
                                 if self.real_time_factor else None),
            "beam": self.beam,
            "notes": list(self.notes),
            "error": self.error,
        }


@dataclass(frozen=True)
class ASRStatus:
    """What the local install can do right now (no network access)."""

    available: bool
    reasons: list[str]
    lib_path: str = ""
    lib_version: int | None = None
    models_dir: str = ""
    installed_packs: list[str] = field(default_factory=list)
    languages: list[dict[str, Any]] = field(default_factory=list)
    helpers_installed: list[str] = field(default_factory=list)
    build_hint: str = BUILD_HINT

    def as_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "reasons": list(self.reasons),
            "library_path": self.lib_path,
            "library_version": self.lib_version,
            "models_dir": self.models_dir,
            "installed_packs": list(self.installed_packs),
            "installed_helpers": list(self.helpers_installed),
            "languages": list(self.languages),
            "build_hint": self.build_hint,
        }


class TinyASRTranscriber:
    """Loads TinyASR once and transcribes 16 kHz mono float32 audio."""

    def __init__(self, root: Path | str | None = None, *, lib_path: str | None = None,
                 threads: int | None = None, allow_network: bool = False,
                 max_seconds: int = DEFAULT_MAX_SECONDS,
                 max_bytes: int = DEFAULT_MAX_BYTES, model_cache_size: int = 2):
        self.registry = ModelRegistry(root)
        self.lib_path = lib_path
        self.threads = threads
        self.allow_network = allow_network
        self.max_seconds = max_seconds
        self.max_bytes = max_bytes
        self.model_cache_size = max(1, model_cache_size)
        self._library: TinyASRLibrary | None = None
        self._library_error: str = ""
        self._models: dict[str, Models] = {}
        self._models_order: list[str] = []
        self._lid = None
        self._lid_error = ""
        self._lock = threading.RLock()

    # ------------------------------------------------------------- resources
    @property
    def library(self) -> TinyASRLibrary:
        if self._library is not None:
            return self._library
        if self._library_error:
            raise TinyASRUnavailable(self._library_error)
        try:
            self._library = TinyASRLibrary(self.lib_path or find_library())
        except TinyASRError as exc:
            self._library_error = str(exc)
            raise
        return self._library

    def _models_for(self, pack_path: Path, vad_path: Path, para_path: Path | None) -> Models:
        key = str(pack_path)
        if key in self._models:
            return self._models[key]
        library = self.library
        models = library.load_models(pack_path, vad_path, para_path=para_path,
                                     threads=self.threads or 0)
        self._models[key] = models
        self._models_order.append(key)
        while len(self._models_order) > self.model_cache_size:
            evicted = self._models_order.pop(0)
            stale = self._models.pop(evicted, None)
            if stale is not None:
                stale.close()
        return models

    def _language_identifier(self):
        if self._lid is not None:
            return self._lid
        if self._lid_error:
            return None
        try:
            library = self.library
            lid_path = self.registry.helper_path("tinylid")
            if lid_path is None:
                self._lid_error = "tinylid model is not installed"
                return None
            self._lid = library.load_language_identifier(
                lid_path, self.registry.helper_path("silero-vad"))
        except Exception as exc:  # noqa: BLE001 - language ID is optional, never fatal
            self._lid_error = str(exc) or type(exc).__name__
            return None
        return self._lid

    def close(self) -> None:
        with self._lock:
            for models in self._models.values():
                models.close()
            self._models.clear()
            self._models_order.clear()
            if self._lid is not None:
                self._lid.close()
                self._lid = None

    # ---------------------------------------------------------------- status
    def status(self) -> ASRStatus:
        """Describe the local install without contacting the network."""
        reasons: list[str] = []
        lib_version: int | None = None
        lib_path = ""
        try:
            library = self.library
            lib_version = library.version
            lib_path = str(library.path)
        except TinyASRError as exc:
            reasons.append(str(exc))

        installed = self.registry.installed()
        helpers = sorted(name for name in installed if name in {*HELPER_CODES, "silero_vad",
                                                                "tinylid", "tinypar"})
        vad = self.registry.helper_path("silero-vad")
        if vad is None:
            reasons.append("Silero VAD (silero_vad.onnx) is not installed")

        languages: list[dict[str, Any]] = []
        installed_packs: list[str] = []
        try:
            entries = self.registry.entries(allow_network=False)
        except ModelRegistryError as exc:
            entries = []
            reasons.append(str(exc))
        if entries and lib_version is None:
            reasons.append("libtinyasr is unavailable, so model packs cannot be resolved")
        elif entries:
            best = resolve(entries, lib_version)
            for row in group_languages(best):
                pack = entry_filename(row["pack"])
                ready = (self.registry.models_dir / pack).is_file()
                if ready:
                    installed_packs.append(pack)
                languages.append({
                    "code": row["code"],
                    "name": row["name"],
                    "variants": row["variants"],
                    "pack": pack,
                    "pack_version": row["version"],
                    "installed": ready,
                })
            if not any(item["installed"] for item in languages):
                reasons.append(
                    "no speech model pack is installed; run scripts/fetch_tinyasr_models.py "
                    "--languages hi,mr,en")

        available = bool(lib_version is not None and vad is not None
                         and any(item["installed"] for item in languages))
        if installed_packs:
            unique = []
            for name in installed_packs:
                if name not in unique:
                    unique.append(name)
            installed_packs = unique
        return ASRStatus(
            available=available,
            reasons=[] if available else reasons,
            lib_path=lib_path,
            lib_version=lib_version,
            models_dir=str(self.registry.models_dir),
            installed_packs=installed_packs,
            languages=languages,
            helpers_installed=helpers,
        )

    def installed_language_codes(self) -> list[str]:
        """Resolvable codes whose pack is already on disk, India-first."""
        status = self.status()
        codes: list[str] = []
        for row in status.languages:
            if not row["installed"]:
                continue
            for variant in row["variants"]:
                codes.append(variant)
        order = {code: index for index, code in enumerate(
            normalize_code(item) for item in PREFERRED_LANGUAGES)}
        return sorted(codes, key=lambda code: (order.get(base_language(code), len(order)), code))

    # ----------------------------------------------------------- transcribe
    def _choose_language(self, samples: Any, requested: str | None
                         ) -> tuple[str, str, float, bool, list[str]]:
        """Resolve one language code: ``(code, pretty name, probability, was_auto, notes)``."""
        notes: list[str] = []
        codes = self.installed_language_codes()
        if not codes:
            raise TinyASRUnavailable(
                "no TinyASR speech pack is installed; run "
                "scripts/fetch_tinyasr_models.py --languages hi,mr,en")
        wanted = (requested or "auto").strip()
        if wanted and normalize_code(wanted) not in {"auto", "detect"}:
            key = normalize_code(wanted)
            match = next((code for code in codes if normalize_code(code) == key), None)
            if match is None:
                match = next((code for code in codes if base_language(code) == base_language(key)), None)
            if match is None:
                raise TinyASRUnavailable(
                    f"language {wanted!r} is not installed. Installed: {', '.join(codes)}")
            return match, display_name(match), 1.0, False, notes

        candidates = sorted({base_language(code) for code in codes},
                            key=lambda code: (PREFERRED_LANGUAGES.index(code)
                                              if code in PREFERRED_LANGUAGES else len(PREFERRED_LANGUAGES),
                                              code))
        # One code per base language, default variant first, as tinylid expects.
        primary = [next(code for code in codes if base_language(code) == base) for base in candidates]
        fallback = primary[0]
        identifier = self._language_identifier()
        if identifier is None:
            reason = self._lid_error or "tinylid is unavailable"
            notes.append(f"spoken-language detection unavailable ({reason}); "
                         f"used {display_name(fallback)}")
            return fallback, display_name(fallback), 0.0, True, notes
        spoken = samples[: 16_000 * 30]
        try:
            detected, probability = identifier.detect(spoken, ",".join(primary))
        except TinyASRError as exc:
            notes.append(f"spoken-language detection failed ({exc}); used {display_name(fallback)}")
            return fallback, display_name(fallback), 0.0, True, notes
        if not detected:
            notes.append("no speech detected by tinylid; used "
                         f"{display_name(fallback)}")
            return fallback, display_name(fallback), 0.0, True, notes
        chosen = next((code for code in codes if normalize_code(code) == normalize_code(detected)),
                      None)
        if chosen is None:
            chosen = next((code for code in codes
                           if base_language(code) == base_language(detected)), fallback)
        if probability < MIN_DETECTION_PROBABILITY:
            notes.append(
                f"spoken language was uncertain ({probability:.2f} < "
                f"{MIN_DETECTION_PROBABILITY}); used {display_name(fallback)} - "
                "pick the language manually for a better transcript")
            return fallback, display_name(fallback), probability, True, notes
        notes.append(f"spoken language detected as {display_name(chosen)} ({probability:.2f})")
        return chosen, display_name(chosen), probability, True, notes

    def transcribe(self, samples: Any, *, duration_s: float = 0.0, language: str | None = None,
                   beam: int = DEFAULT_BEAM,
                   progress: Callable[[float], None] | None = None) -> Transcript:
        """Transcribe normalised 16 kHz mono float32 audio; never raises for audio issues."""
        started = time.perf_counter()
        try:
            code, pretty, probability, was_auto, notes = self._choose_language(samples, language)
        except TinyASRError as exc:
            return Transcript(status=(TRANSCRIPT_UNAVAILABLE
                                      if isinstance(exc, TinyASRUnavailable) else TRANSCRIPT_FAILED),
                              error=str(exc), language=language or "auto",
                              duration_s=duration_s,
                              elapsed_s=time.perf_counter() - started)
        try:
            with self._lock:
                entry = self._entry_for(code)
                pack_path = self.registry.path_for(entry)
                record = self.registry.manifest().get(pack_path.name) or {}
                lib_version = self.library.version
                if pack_path.is_file() and int(record.get("version", 0) or 0) > lib_version:
                    raise TinyASRError(
                        f"{pack_path.name} was built for TinyASR {record.get('version')} "
                        f"but the installed library is {lib_version}; re-run the fetch script")
                vad_path = self.registry.helper_path("silero-vad")
                if vad_path is None:
                    raise TinyASRUnavailable(
                        "Silero VAD (silero_vad.onnx) is not installed; re-run "
                        "scripts/fetch_tinyasr_models.py")
                models = self._models_for(pack_path, vad_path,
                                          self.registry.helper_path("tinypar"))
                words, decoded_s = self.library.transcribe(models, samples, code,
                                                           beam=beam, progress=progress)
        except TinyASRError as exc:
            return Transcript(status=(TRANSCRIPT_UNAVAILABLE
                                      if isinstance(exc, TinyASRUnavailable) else TRANSCRIPT_FAILED),
                              error=str(exc), language=code, language_name=pretty,
                              duration_s=duration_s, language_auto=was_auto,
                              elapsed_s=time.perf_counter() - started, notes=notes)
        text = words_to_text(words)
        elapsed = time.perf_counter() - started
        rtf = (duration_s / elapsed) if duration_s > 0 and elapsed > 0 else None
        if not text.strip():
            return Transcript(status=TRANSCRIPT_NO_SPEECH, text="", words=[],
                              language=code, language_name=pretty,
                              language_probability=probability, language_auto=was_auto,
                              pack=pack_path.name, library_version=lib_version,
                              duration_s=duration_s, elapsed_s=elapsed,
                              real_time_factor=rtf, beam=beam,
                              notes=notes + ["no speech was recognised in this audio"],
                              error="")
        return Transcript(status=TRANSCRIPT_OK, text=text,
                          words=[word.as_dict() for word in words],
                          language=code, language_name=pretty,
                          language_probability=probability, language_auto=was_auto,
                          pack=pack_path.name, library_version=lib_version,
                          duration_s=duration_s or decoded_s, elapsed_s=elapsed,
                          real_time_factor=rtf, beam=beam, notes=notes)

    def _entry_for(self, code: str) -> dict[str, Any]:
        entry = self.registry.resolve_for(self.library.version,
                                          allow_network=self.allow_network).get(normalize_code(code))
        if entry is None:
            entry = self.registry.resolve_for(
                self.library.version, allow_network=self.allow_network).get(base_language(code))
        if entry is None:
            raise TinyASRUnavailable(f"no TinyASR pack provides {code!r}")
        path = self.registry.path_for(entry)
        if not path.is_file():
            if not self.allow_network:
                raise TinyASRUnavailable(
                    f"model file {path.name} is not installed; run "
                    f"scripts/fetch_tinyasr_models.py --languages {code}")
            self.registry.download(entry)
        return entry

    # ---------------------------------------------------------------- audio
    def decode_and_transcribe(self, data: bytes, *, filename: str = "",
                              language: str | None = None, beam: int = DEFAULT_BEAM,
                              progress: Callable[[float], None] | None = None) -> tuple[
                                  DecodedAudio | None, Transcript]:
        """Decode untrusted audio bytes and transcribe them in one step."""
        try:
            decoded = decode_audio_bytes(data, filename=filename, max_bytes=self.max_bytes,
                                         max_seconds=self.max_seconds)
        except AudioError as exc:
            return None, Transcript(status=TRANSCRIPT_FAILED, error=str(exc),
                                    language=language or "auto")
        transcript = self.transcribe(decoded.samples, duration_s=decoded.duration_s,
                                     language=language, beam=beam, progress=progress)
        transcript.notes = list(decoded.notes) + transcript.notes
        return decoded, transcript


__all__ = [
    "ASRStatus", "DEFAULT_BEAM", "MIN_DETECTION_PROBABILITY", "PREFERRED_LANGUAGES",
    "TRANSCRIPT_FAILED", "TRANSCRIPT_NO_SPEECH", "TRANSCRIPT_OK", "TRANSCRIPT_UNAVAILABLE",
    "TinyASRTranscriber", "Transcript",
]
