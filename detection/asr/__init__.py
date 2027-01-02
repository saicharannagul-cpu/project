"""Optional on-device speech recognition for Digital Kavach (TinyASR).

Import cost is kept low and the native library is loaded lazily, so a clone
with no Rust build and no downloaded weights still runs every text/URL/QR scan
exactly as before.

Quick start
-----------
>>> from detection.asr.transcriber import TinyASRTranscriber
>>> status = TinyASRTranscriber().status()          # no network access
>>> status.available                                 # doctest: +SKIP
True

See ``docs/TINYASR_VOICE_SCAMS.md`` for build and model-fetch instructions.
"""
from __future__ import annotations

from detection.asr.audio import (  # noqa: F401
    AudioError, DecodedAudio, decode_audio_bytes, decode_audio_file, wav_container,
)
from detection.asr.model_registry import (  # noqa: F401
    INDIA_LANGUAGE_ORDER, ModelRegistry, ModelRegistryError, display_name, resolve,
)
from detection.asr.transcriber import (  # noqa: F401
    ASRStatus, TinyASRTranscriber, Transcript,
)

__all__ = [
    "ASRStatus", "AudioError", "DecodedAudio", "INDIA_LANGUAGE_ORDER", "ModelRegistry",
    "ModelRegistryError", "TinyASRTranscriber", "Transcript", "decode_audio_bytes",
    "decode_audio_file", "display_name", "resolve", "wav_container",
]
