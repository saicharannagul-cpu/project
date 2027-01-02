"""ctypes binding for the TinyASR C API (``libtinyasr``).

TinyASR is a Rust library shipped with a C API (``tinyasr.h`` / ``tinylid.h``).
Python loads the shared object directly, so no Python wheel, service or paid
API is involved: the same ``libtinyasr`` binary a mobile build uses runs here.

This module is deliberately defensive. A missing library, a library built
without the ``c-api`` feature, an unreadable model pack or a failed load all
raise :class:`TinyASRUnavailable`/:class:`TinyASRError` with an actionable
message; nothing is imported at module scope that could crash an app that does
not use voice scanning at all.

Build (once, on the machine that runs the scan)::

    git clone https://github.com/dkaraush/tinyasr.git
    cd tinyasr
    cargo build --release --features c-api
    export DK_TINYASR_LIB="$PWD/target/release/libtinyasr.so"

Upstream: https://huggingface.co/TelegramMessenger/TinyASR (Apache-2.0)
"""
from __future__ import annotations

import ctypes
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

try:  # pragma: no cover - settings always exists inside the repo
    from config.settings import ASR_DIR, SETTINGS
except Exception:  # pragma: no cover
    ASR_DIR = Path("data/tinyasr")
    SETTINGS = None

_ERR_LEN = 512
_DEFAULT_CHUNK = 16_000 * 10  # 10 s of audio per push: bounded RAM, visible progress


class TinyASRError(RuntimeError):
    """The library is present but a call failed."""


class TinyASRUnavailable(TinyASRError):
    """The native library or one of its model files cannot be used here."""


BUILD_HINT = (
    "Build the native library once: "
    "`git clone https://github.com/dkaraush/tinyasr.git && cd tinyasr && "
    "cargo build --release --features c-api`, then set DK_TINYASR_LIB to "
    "target/release/libtinyasr.so (libtinyasr.dylib on macOS, tinyasr.dll on Windows)."
)


def library_candidates(explicit: str | None = None) -> list[Path]:
    """Shared-object paths to try, most specific first."""
    names = ["libtinyasr.so", "libtinyasr.dylib", "tinyasr.dll", "libtinyasr.dll"]
    roots: list[Path] = []
    for value in (explicit, os.environ.get("DK_TINYASR_LIB", ""),
                  getattr(SETTINGS, "tinyasr_lib", "") if SETTINGS else ""):
        if value and str(value).strip():
            roots.append(Path(str(value).strip()).expanduser())
    base = Path(ASR_DIR)
    roots.extend([base / "lib", base, base.parent / "lib"])
    candidates: list[Path] = []
    for root in roots:
        if root.is_file() and root.suffix in {".so", ".dylib", ".dll"}:
            candidates.append(root)
        elif root.is_dir():
            candidates.extend(root / name for name in names)
    return candidates


def find_library(explicit: str | None = None) -> Path | None:
    """First existing shared object, or ``None`` when TinyASR is not installed."""
    for candidate in library_candidates(explicit):
        if candidate.is_file():
            return candidate
    return None


@dataclass
class Word:
    """One recognised word with its timing in seconds."""

    text: str
    start: float
    end: float

    def as_dict(self) -> dict[str, Any]:
        return {"text": self.text, "start": round(self.start, 3), "end": round(self.end, 3)}


def words_to_text(words: Iterable[dict[str, Any] | Word]) -> str:
    """Join recognised words into text.

    ``tinypar`` emits line/paragraph breaks as words whose text is ``"\n"`` (or
    ``"\n\n"``) and flagged ``join``; those become real breaks instead of
    stray newlines or lost spacing.
    """
    out = ""
    for item in words:
        text = item.text if isinstance(item, Word) else str(item.get("text", ""))
        if not text:
            continue
        leading_breaks = len(text) - len(text.lstrip("\n"))
        body = text.strip("\n").strip()
        if leading_breaks and out:
            out = out.rstrip() + "\n" * leading_breaks
        if not body:
            continue
        if out and not out.endswith(("\n", " ")):
            out += " "
        out += body
    return out.strip()


def _parse_words(payload: bytes | None) -> list[Word]:
    if not payload:
        return []
    try:
        decoded = json.loads(payload.decode("utf-8", errors="replace"))
    except ValueError as exc:
        raise TinyASRError("library returned malformed word JSON") from exc
    if not isinstance(decoded, list):
        raise TinyASRError("library returned an unexpected word payload")
    words: list[Word] = []
    for item in decoded:
        if not isinstance(item, dict):
            continue
        text = item.get("text")
        if not isinstance(text, str):
            continue
        try:
            start = float(item.get("start", 0.0) or 0.0)
            end = float(item.get("end", start) or start)
        except (TypeError, ValueError):
            start, end = 0.0, 0.0
        words.append(Word(text=text, start=max(0.0, start), end=max(start, end)))
    return words


class Models:
    """Handle to a loaded recogniser pack plus its Silero VAD."""

    def __init__(self, lib: "TinyASRLibrary", pointer: int, path: Path):
        self._lib = lib
        self._pointer = pointer
        self.path = path
        self._freed = False
        self._languages: tuple[str, ...] | None = None

    @property
    def languages(self) -> tuple[str, ...]:
        if self._languages is None:
            lib = self._lib.lib
            count = int(lib.tinyasr_lang_count(ctypes.c_void_p(self._pointer)))
            values: list[str] = []
            for index in range(count):
                raw = lib.tinyasr_lang(ctypes.c_void_p(self._pointer), ctypes.c_uint32(index))
                if raw:
                    values.append(raw.decode("utf-8", errors="replace"))
            self._languages = tuple(values)
        return self._languages

    def set_threads(self, threads: int) -> None:
        self._lib.lib.tinyasr_set_threads(ctypes.c_void_p(self._pointer),
                                          ctypes.c_uint32(max(0, int(threads))))

    def close(self) -> None:
        if not self._freed and self._pointer:
            self._lib.lib.tinyasr_free(ctypes.c_void_p(self._pointer))
            self._freed = True
            self._pointer = 0

    def __del__(self):  # pragma: no cover - best-effort cleanup
        try:
            self.close()
        except Exception:  # noqa: BLE001 - interpreter shutdown
            pass

    def __enter__(self) -> "Models":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class LanguageIdentifier:
    """tinylid: which of the candidate languages is spoken."""

    def __init__(self, lib: "TinyASRLibrary", pointer: int):
        self._lib = lib
        self._pointer = pointer
        self._freed = False

    def detect(self, samples: Any, candidates: str) -> tuple[str, float]:
        """Return ``(code, probability)``; ``("", 0.0)`` when there is no speech."""
        lib = self._lib.lib
        detect = getattr(lib, "tinylid_detect", None)
        if detect is None:
            return "", 0.0
        pcm = _as_float32(samples)
        out = ctypes.create_string_buffer(64)
        probability = ctypes.c_float(0.0)
        result = detect(ctypes.c_void_p(self._pointer),
                        pcm.ctypes.data_as(ctypes.POINTER(ctypes.c_float)),
                        ctypes.c_size_t(len(pcm)),
                        candidates.encode("utf-8"), out, ctypes.c_size_t(len(out)),
                        ctypes.byref(probability))
        if result != 1:
            return "", 0.0
        return out.value.decode("utf-8", errors="replace"), float(probability.value)

    def close(self) -> None:
        if self._freed or not self._pointer:
            return
        free = getattr(self._lib.lib, "tinylid_free", None)
        if free is not None:
            free(ctypes.c_void_p(self._pointer))
        self._freed = True
        self._pointer = 0

    def __del__(self):  # pragma: no cover - best-effort cleanup
        try:
            self.close()
        except Exception:  # noqa: BLE001 - interpreter shutdown
            pass


def _as_float32(samples: Any) -> Any:
    """Validate/normalise PCM to a contiguous 1-D float32 array."""
    try:
        import numpy as np
    except ImportError as exc:  # pragma: no cover - numpy is pinned
        raise TinyASRUnavailable("numpy is required for voice scanning") from exc
    array = np.asarray(samples, dtype=np.float32)
    if array.ndim != 1:
        raise TinyASRError("audio must be mono (1-D) float32 samples")
    array = np.nan_to_num(array, nan=0.0, posinf=0.0, neginf=0.0)
    return np.ascontiguousarray(np.clip(array, -1.0, 1.0), dtype=np.float32)


class TinyASRLibrary:
    """Loaded ``libtinyasr`` with the symbols this integration uses."""

    REQUIRED = ("tinyasr_version", "tinyasr_load_file", "tinyasr_free",
                "tinyasr_file_new", "tinyasr_file_push", "tinyasr_file_next",
                "tinyasr_file_finish", "tinyasr_file_free", "tinyasr_set_threads")

    def __init__(self, path: Path | str | None = None):
        resolved = Path(path) if path else find_library()
        if resolved is None or not Path(resolved).is_file():
            raise TinyASRUnavailable(f"libtinyasr not found. {BUILD_HINT}")
        self.path = Path(resolved)
        try:
            self.lib = ctypes.CDLL(str(self.path))
        except OSError as exc:
            raise TinyASRUnavailable(
                f"libtinyasr could not be loaded ({exc}). Check the architecture matches "
                f"this Python ({sys.platform}). {BUILD_HINT}") from exc
        missing = [name for name in self.REQUIRED if not hasattr(self.lib, name)]
        if missing:
            raise TinyASRUnavailable(
                "libtinyasr is missing symbols " + ", ".join(missing)
                + "; rebuild it with `--features c-api`.")
        self._declare()

    # ----------------------------------------------------------- signatures
    def _declare(self) -> None:
        lib = self.lib
        lib.tinyasr_version.restype = ctypes.c_uint32
        lib.tinyasr_version.argtypes = []

        lib.tinyasr_load_file.restype = ctypes.c_void_p
        lib.tinyasr_load_file.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                                          ctypes.c_char_p, ctypes.c_size_t]

        lib.tinyasr_free.restype = None
        lib.tinyasr_free.argtypes = [ctypes.c_void_p]

        lib.tinyasr_set_threads.restype = None
        lib.tinyasr_set_threads.argtypes = [ctypes.c_void_p, ctypes.c_uint32]

        lib.tinyasr_lang_count.restype = ctypes.c_uint32
        lib.tinyasr_lang_count.argtypes = [ctypes.c_void_p]
        lib.tinyasr_lang.restype = ctypes.c_char_p
        lib.tinyasr_lang.argtypes = [ctypes.c_void_p, ctypes.c_uint32]

        lib.tinyasr_file_new.restype = ctypes.c_void_p
        lib.tinyasr_file_new.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32,
                                         ctypes.c_char_p, ctypes.c_size_t]
        lib.tinyasr_file_push.restype = None
        lib.tinyasr_file_push.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_float),
                                          ctypes.c_size_t]
        lib.tinyasr_file_next.restype = ctypes.c_char_p
        lib.tinyasr_file_next.argtypes = [ctypes.c_void_p]
        lib.tinyasr_file_finish.restype = None
        lib.tinyasr_file_finish.argtypes = [ctypes.c_void_p]
        lib.tinyasr_file_free.restype = None
        lib.tinyasr_file_free.argtypes = [ctypes.c_void_p]
        lib.tinyasr_file_progress.restype = ctypes.c_float
        lib.tinyasr_file_progress.argtypes = [ctypes.c_void_p]

        if hasattr(lib, "tinyasr_set_para_file"):
            lib.tinyasr_set_para_file.restype = ctypes.c_int
            lib.tinyasr_set_para_file.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
                                                  ctypes.c_char_p, ctypes.c_size_t]

        if hasattr(lib, "tinylid_load"):
            lib.tinylid_load.restype = ctypes.c_void_p
            lib.tinylid_load.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
            lib.tinylid_set_vad.restype = ctypes.c_int
            lib.tinylid_set_vad.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
            lib.tinylid_detect.restype = ctypes.c_int
            lib.tinylid_detect.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_float),
                                           ctypes.c_size_t, ctypes.c_char_p, ctypes.c_char_p,
                                           ctypes.c_size_t, ctypes.POINTER(ctypes.c_float)]
            if hasattr(lib, "tinylid_free"):
                lib.tinylid_free.restype = None
                lib.tinylid_free.argtypes = [ctypes.c_void_p]

    # ------------------------------------------------------------ metadata
    @property
    def version(self) -> int:
        return int(self.lib.tinyasr_version())

    def __repr__(self) -> str:  # pragma: no cover - diagnostics
        return f"<TinyASRLibrary path={self.path} version={self.version}>"

    # -------------------------------------------------------------- models
    def load_models(self, asr_path: Path | str, vad_path: Path | str, *,
                    para_path: Path | str | None = None, threads: int = 0) -> Models:
        """Load one recogniser pack and the Silero VAD file (both uncompressed)."""
        asr = Path(asr_path)
        vad = Path(vad_path)
        for label, path in (("recogniser", asr), ("Silero VAD", vad)):
            if not path.is_file():
                raise TinyASRUnavailable(f"TinyASR {label} file not found: {path}")
        err = ctypes.create_string_buffer(_ERR_LEN)
        pointer = self.lib.tinyasr_load_file(str(asr).encode(), str(vad).encode(),
                                             err, ctypes.c_size_t(_ERR_LEN))
        if not pointer:
            detail = err.value.decode("utf-8", errors="replace") or "unknown load error"
            raise TinyASRError(
                f"TinyASR could not load {asr.name}: {detail}. "
                "Delete the file and re-run scripts/fetch_tinyasr_models.py.")
        models = Models(self, pointer, asr)
        if threads:
            models.set_threads(threads)
        if para_path:
            self._set_paragraph_model(models, Path(para_path))
        return models

    def _set_paragraph_model(self, models: Models, para_path: Path) -> bool:
        setter = getattr(self.lib, "tinyasr_set_para_file", None)
        if setter is None or not para_path.is_file():
            return False
        err = ctypes.create_string_buffer(_ERR_LEN)
        return setter(ctypes.c_void_p(models._pointer), str(para_path).encode(),
                      err, ctypes.c_size_t(_ERR_LEN)) == 1

    # ---------------------------------------------------------- recognise
    def transcribe(self, models: Models, samples: Any, language: str, *,
                   beam: int = 0, chunk_samples: int = _DEFAULT_CHUNK,
                   progress: Callable[[float], None] | None = None) -> tuple[list[Word], float]:
        """Whole-file second pass. Returns ``(words, decoded_seconds)``.

        Audio is pushed in bounded chunks and ready pieces are drained after
        each push, which keeps RAM flat on long recordings and lets the caller
        show progress.
        """
        pcm = _as_float32(samples)
        if not pcm.size:
            raise TinyASRError("no audio samples to transcribe")
        if not language:
            raise TinyASRError("a single language code is required")
        err = ctypes.create_string_buffer(_ERR_LEN)
        file_ptr = self.lib.tinyasr_file_new(ctypes.c_void_p(models._pointer),
                                             language.encode("utf-8"),
                                             ctypes.c_uint32(max(0, int(beam))),
                                             err, ctypes.c_size_t(_ERR_LEN))
        if not file_ptr:
            detail = err.value.decode("utf-8", errors="replace") or "unknown error"
            supported = ", ".join(models.languages) or "unknown"
            raise TinyASRError(
                f"TinyASR rejected language {language!r}: {detail}. "
                f"This pack supports: {supported}")
        words: list[Word] = []
        try:
            step = max(1, int(chunk_samples))
            for start in range(0, len(pcm), step):
                chunk = pcm[start:start + step]
                self.lib.tinyasr_file_push(ctypes.c_void_p(file_ptr),
                                           chunk.ctypes.data_as(ctypes.POINTER(ctypes.c_float)),
                                           ctypes.c_size_t(len(chunk)))
                while True:
                    payload = self.lib.tinyasr_file_next(ctypes.c_void_p(file_ptr))
                    if not payload:
                        break
                    words.extend(_parse_words(payload))
                if progress is not None:
                    try:
                        done = min(1.0, (start + len(chunk)) / float(len(pcm)))
                        progress(done)
                    except Exception:  # noqa: BLE001 - a UI callback must not break a scan
                        pass
            self.lib.tinyasr_file_finish(ctypes.c_void_p(file_ptr))
            while True:
                payload = self.lib.tinyasr_file_next(ctypes.c_void_p(file_ptr))
                if not payload:
                    break
                words.extend(_parse_words(payload))
        finally:
            self.lib.tinyasr_file_free(ctypes.c_void_p(file_ptr))
        return words, len(pcm) / 16_000.0

    # ------------------------------------------------------------- tinylid
    def load_language_identifier(self, model_path: Path | str, vad_path: Path | str | None = None
                                 ) -> LanguageIdentifier:
        loader = getattr(self.lib, "tinylid_load", None)
        if loader is None:
            raise TinyASRUnavailable("this libtinyasr build has no tinylid symbols")
        path = Path(model_path)
        if not path.is_file():
            raise TinyASRUnavailable(f"tinylid model not found: {path}")
        data = path.read_bytes()
        pointer = loader(data, ctypes.c_size_t(len(data)))
        if not pointer:
            raise TinyASRError(f"tinylid could not load {path.name}")
        identifier = LanguageIdentifier(self, pointer)
        if vad_path and Path(vad_path).is_file():
            vad_data = Path(vad_path).read_bytes()
            try:
                self.lib.tinylid_set_vad(ctypes.c_void_p(identifier._pointer), vad_data,
                                         ctypes.c_size_t(len(vad_data)))
            except Exception:  # noqa: BLE001 - VAD is an accuracy aid, not required
                pass
        return identifier


def availability(explicit: str | None = None) -> tuple[bool, str]:
    """Cheap probe used by status screens: ``(available, human-readable reason)``."""
    path = Path(explicit) if explicit else find_library()
    if path is None:
        return False, f"libtinyasr not found. {BUILD_HINT}"
    try:
        library = TinyASRLibrary(path)
    except TinyASRError as exc:
        return False, str(exc)
    return True, f"libtinyasr {library.version} at {library.path}"


__all__ = [
    "BUILD_HINT", "LanguageIdentifier", "Models", "TinyASRError", "TinyASRLibrary",
    "TinyASRUnavailable", "Word", "availability", "find_library", "library_candidates",
    "words_to_text",
]
