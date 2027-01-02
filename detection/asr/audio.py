"""Audio decoding for Digital Kavach voice scans.

TinyASR always consumes **mono, 16 kHz, float32 in [-1, 1]** audio, while a
forwarded scam call arrives as whatever the phone or messaging app recorded
(8 kHz mono AMR, 44.1 kHz stereo MP3, 48 kHz M4A, ...). This module normalises
any supported input to that contract and enforces byte/duration caps *before*
a decoder or the ASR model sees untrusted data.

Decoding has no network side effects and never follows anything embedded in the
file. Supported inputs, in order of preference:

1. WAV/PCM through the standard library (always available) - 8/16/24/32-bit
   integer PCM, any channel count, any sample rate.
2. Anything ``soundfile`` (libsndfile) can read - FLAC, OGG/Opus, MP3, and
   float WAV/CAF - when the optional dependency is installed.
3. Anything the local ``ffmpeg`` binary can decode - M4A/AAC/AMR/WEBM - when
   ffmpeg is on ``PATH``.

When none of those can read the container, the caller gets an actionable
:class:`AudioError` instead of a silent empty transcript.
"""
from __future__ import annotations

import io
import math
import shutil
import subprocess
import wave
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

TARGET_SAMPLE_RATE = 16_000
#: TinyASR runs a bounded sliding window, but a call recording long enough to
#: exhaust memory still has to be rejected before decoding.
DEFAULT_MAX_SECONDS = 300
DEFAULT_MAX_BYTES = 25 * 1024 * 1024
WAV_EXTENSIONS = frozenset({".wav", ".wave", ".bwf"})


class AudioError(ValueError):
    """Raised when audio cannot be decoded into mono 16 kHz float32."""


@dataclass(frozen=True)
class DecodedAudio:
    """Normalised audio ready for TinyASR, plus what was done to it."""

    samples: Any                     # numpy.ndarray, shape (n,), float32, 16 kHz, mono
    duration_s: float
    source_format: str
    source_sample_rate: int
    source_channels: int
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "duration_s": round(self.duration_s, 3),
            "source_format": self.source_format,
            "source_sample_rate": self.source_sample_rate,
            "source_channels": self.source_channels,
            "samples": int(getattr(self.samples, "shape", (0,))[0]),
            "notes": list(self.notes),
        }


def _numpy():
    try:
        import numpy as np
    except ImportError as exc:  # pragma: no cover - numpy is a pinned requirement
        raise AudioError("numpy is required for audio scanning; install requirements.txt") from exc
    return np


def _downmix_and_convert(raw: Any, channels: int) -> Any:
    """Return 1-D float32 samples in [-1, 1] from a (frames, channels) array."""
    np = _numpy()
    data = np.asarray(raw, dtype=np.float32)
    if data.ndim == 1:
        data = data.reshape(-1, 1)
    if data.size == 0:
        raise AudioError("the audio file contains no samples")
    if channels and data.shape[1] != channels:
        raise AudioError("audio channel count does not match the decoded frames")
    mono = data.mean(axis=1) if data.shape[1] > 1 else data[:, 0]
    mono = np.nan_to_num(mono, nan=0.0, posinf=0.0, neginf=0.0)
    return np.clip(mono, -1.0, 1.0).astype(np.float32, copy=False)


def _resample(mono: Any, source_rate: int) -> tuple[Any, list[str]]:
    """Resample to 16 kHz with a polyphase filter when SciPy is available."""
    np = _numpy()
    if source_rate == TARGET_SAMPLE_RATE:
        return mono, []
    if source_rate <= 0:
        raise AudioError("invalid sample rate in the audio file")
    notes: list[str] = []
    try:
        from math import gcd

        from scipy.signal import resample_poly
    except ImportError:
        target_len = max(1, int(round(len(mono) * TARGET_SAMPLE_RATE / source_rate)))
        src_idx = np.linspace(0.0, len(mono) - 1, num=target_len, dtype=np.float64)
        note = "resampled with linear interpolation (SciPy unavailable); accuracy is slightly reduced"
        notes.append(note)
        return np.interp(src_idx, np.arange(len(mono)), mono).astype(np.float32), notes
    divisor = gcd(int(source_rate), TARGET_SAMPLE_RATE)
    up = TARGET_SAMPLE_RATE // divisor
    down = int(source_rate) // divisor
    return resample_poly(mono, up, down).astype(np.float32, copy=False), notes


def _decode_pcm(raw: bytes, sample_width: int, channels: int) -> Any:
    """Decode interleaved PCM bytes into a ``(frames, channels)`` float array."""
    np = _numpy()
    if sample_width == 1:
        data = (np.frombuffer(raw, dtype=np.uint8).astype(np.float32) - 128.0) / 128.0
    elif sample_width == 2:
        data = np.frombuffer(raw, dtype="<i2").astype(np.float32) / 32768.0
    elif sample_width == 3:
        buf = np.frombuffer(raw, dtype=np.uint8)
        usable = (len(buf) // 3) * 3
        buf = buf[:usable].reshape(-1, 3).astype(np.int32)
        values = (buf[:, 0] | (buf[:, 1] << 8) | (buf[:, 2] << 16))
        values = np.where(values & 0x800000, values - 0x1000000, values)
        data = values.astype(np.float32) / float(0x800000)
    elif sample_width == 4:
        data = np.frombuffer(raw, dtype="<i4").astype(np.float32) / float(0x80000000)
    else:
        raise AudioError(f"unsupported PCM sample width: {sample_width * 8} bit")
    if channels > 1:
        usable = (len(data) // channels) * channels
        data = data[:usable].reshape(-1, channels)
    else:
        data = data.reshape(-1, 1)
    return data


def _decode_wav(data: bytes) -> tuple[Any, int, int, str]:
    try:
        with wave.open(io.BytesIO(data), "rb") as wav:
            channels = wav.getnchannels()
            sample_width = wav.getsampwidth()
            rate = wav.getframerate()
            frames = wav.getnframes()
            comptype = wav.getcomptype()
            if comptype != "NONE":
                raise AudioError(
                    f"compressed WAV ({comptype!r}) is unsupported; convert to PCM WAV or install soundfile")
            if channels < 1 or sample_width < 1 or rate <= 0:
                raise AudioError("malformed WAV header")
            raw = wav.readframes(frames)
    except wave.Error as exc:
        raise AudioError(f"not a readable PCM WAV file: {exc}") from exc
    decoded = _decode_pcm(raw, sample_width, channels)
    return decoded, rate, channels, "WAV/PCM"


def _decode_soundfile(data: bytes) -> tuple[Any, int, int, str]:
    try:
        import soundfile as sf
    except ImportError as exc:
        raise AudioError(
            "this audio format needs the optional 'soundfile' package "
            "(pip install soundfile) or ffmpeg on PATH") from exc
    try:
        with sf.SoundFile(io.BytesIO(data)) as handle:
            rate = int(handle.samplerate)
            channels = int(handle.channels)
            if rate <= 0 or channels <= 0:
                raise AudioError("malformed audio header")
            frames = handle.read(dtype="float32", always_2d=True)
            subtype = str(handle.subtype or "")
            format_name = str(handle.format or "audio")
    except AudioError:
        raise
    except Exception as exc:  # noqa: BLE001 - libsndfile raises a wide range
        raise AudioError(f"soundfile could not decode this audio: {type(exc).__name__}") from exc
    return frames, rate, channels, f"{format_name}/{subtype}".strip("/")


def _decode_ffmpeg(data: bytes, *, timeout: float = 60.0) -> tuple[Any, int, int, str]:
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise AudioError(
            "this container (e.g. MP3/M4A/AMR) needs ffmpeg on PATH or the optional "
            "'soundfile' package; convert the recording to 16 kHz mono WAV")
    command = [ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error",
               "-i", "pipe:0", "-vn", "-ac", "1", "-ar", str(TARGET_SAMPLE_RATE),
               "-f", "s16le", "-acodec", "pcm_s16le", "pipe:1"]
    try:
        result = subprocess.run(command, input=data, capture_output=True,
                                timeout=timeout, check=False)  # noqa: S603 - fixed argv
    except (OSError, subprocess.SubprocessError) as exc:
        raise AudioError(f"ffmpeg failed to run: {type(exc).__name__}") from exc
    if result.returncode != 0 or not result.stdout:
        raise AudioError("ffmpeg could not decode this audio file")
    samples = _decode_pcm(result.stdout, 2, 1)
    return samples, TARGET_SAMPLE_RATE, 1, "ffmpeg-decoded"


def _looks_like_wav(data: bytes) -> bool:
    return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE"


def decode_audio_bytes(data: bytes, *, filename: str = "", max_bytes: int = DEFAULT_MAX_BYTES,
                       max_seconds: int = DEFAULT_MAX_SECONDS) -> DecodedAudio:
    """Decode untrusted audio bytes into mono 16 kHz float32.

    Raises :class:`AudioError` for empty, oversized, too long or unsupported
    input. Nothing is written to disk.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("audio data must be bytes")
    payload = bytes(data)
    if not payload:
        raise AudioError("the audio file is empty")
    if len(payload) > max_bytes:
        raise AudioError(
            f"audio file exceeds the {max_bytes // (1024 * 1024)} MB upload cap")
    suffix = Path(filename).suffix.lower() if filename else ""
    notes: list[str] = []

    decoders = []
    if suffix in WAV_EXTENSIONS or _looks_like_wav(payload):
        decoders.append(_decode_soundfile)
        decoders.append(_decode_wav)
    else:
        decoders.append(_decode_soundfile)
        decoders.append(_decode_ffmpeg)
        decoders.append(_decode_wav)

    raw = None
    rate = channels = 0
    source_format = ""
    failures: list[str] = []
    for decoder in decoders:
        try:
            raw, rate, channels, source_format = decoder(payload)
            break
        except AudioError as exc:
            failures.append(str(exc))
        except Exception as exc:  # noqa: BLE001 - a decoder must never abort the scan
            failures.append(f"{decoder.__name__} failed ({type(exc).__name__})")
    if raw is None:
        unique = list(dict.fromkeys(failures)) or ["no decoder accepted the file"]
        raise AudioError("could not decode the audio: " + " | ".join(unique[:2]))

    mono = _downmix_and_convert(raw, channels)
    if channels > 1:
        notes.append(f"downmixed {channels} channels to mono")
    duration = len(mono) / float(rate or TARGET_SAMPLE_RATE)
    if duration <= 0:
        raise AudioError("the audio file contains no samples")
    if duration > max_seconds:
        raise AudioError(
            f"audio is {duration:.1f}s long; the scan limit is {max_seconds}s. "
            "Trim the recording to the suspicious part and try again.")
    mono, resample_notes = _resample(mono, int(rate))
    notes.extend(resample_notes)
    if int(rate) != TARGET_SAMPLE_RATE:
        notes.append(f"resampled {rate} Hz to {TARGET_SAMPLE_RATE} Hz")
    decoded = DecodedAudio(
        samples=mono,
        duration_s=len(mono) / float(TARGET_SAMPLE_RATE),
        source_format=source_format or "unknown",
        source_sample_rate=int(rate),
        source_channels=int(channels),
        notes=notes,
    )
    if not math.isfinite(decoded.duration_s) or decoded.duration_s <= 0:
        raise AudioError("the decoded audio has no usable duration")
    return decoded


def decode_audio_file(path: Path | str, *, max_bytes: int = DEFAULT_MAX_BYTES,
                      max_seconds: int = DEFAULT_MAX_SECONDS) -> DecodedAudio:
    """Read a file from disk (size-capped) and decode it."""
    file_path = Path(path)
    if not file_path.is_file():
        raise AudioError(f"audio file not found: {file_path}")
    size = file_path.stat().st_size
    if size > max_bytes:
        raise AudioError(f"audio file exceeds the {max_bytes // (1024 * 1024)} MB upload cap")
    return decode_audio_bytes(file_path.read_bytes(), filename=file_path.name,
                              max_bytes=max_bytes, max_seconds=max_seconds)


def wav_container(samples: Any, sample_rate: int = TARGET_SAMPLE_RATE) -> bytes:
    """Build a small PCM WAV container (test helper and export utility)."""
    np = _numpy()
    mono = np.asarray(samples, dtype=np.float32).reshape(-1)
    pcm = (np.clip(mono, -1.0, 1.0) * 32767.0).astype("<i2").tobytes()
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(int(sample_rate))
        wav.writeframes(pcm)
    return buffer.getvalue()


def stereo_wav_container(samples: Any, sample_rate: int = TARGET_SAMPLE_RATE) -> bytes:
    """Build a 2-channel PCM WAV container (test helper)."""
    np = _numpy()
    frames = np.asarray(samples, dtype=np.float32).reshape(-1, 1)
    stereo = np.repeat(frames, 2, axis=1).reshape(-1)
    pcm = (np.clip(stereo, -1.0, 1.0) * 32767.0).astype("<i2").tobytes()
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as wav:
        wav.setnchannels(2)
        wav.setsampwidth(2)
        wav.setframerate(int(sample_rate))
        wav.writeframes(pcm)
    return buffer.getvalue()


__all__ = [
    "AudioError", "DecodedAudio", "DEFAULT_MAX_BYTES", "DEFAULT_MAX_SECONDS",
    "TARGET_SAMPLE_RATE", "decode_audio_bytes", "decode_audio_file",
    "stereo_wav_container", "wav_container",
]
