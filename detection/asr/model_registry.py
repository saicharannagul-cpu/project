"""TinyASR model registry: ``models.json`` parsing, version resolution, download.

TinyASR ships one quantised model file per *language group* (for example
``hi-mr-ur.tzf.gz`` holds Hindi, Marathi and Urdu). The published
``models.json`` lists, for every entry, the language codes it can recognise and
the **lowest library version** allowed to read that file. This module implements
the documented resolution rule so Digital Kavach never loads a file the local
library cannot read:

    For each language code, pick the entry with the highest ``version`` that is
    ``<= tinyasr_version()``. Ignore newer entries completely.

Code matching ignores case and treats ``_`` as ``-`` (the library reports
``sr_latn`` for ``sr-Latn``). Nothing here contacts the network unless
``refresh()``/``download()`` is called explicitly, so a fully offline install
keeps working from the on-disk cache.

Reference: https://huggingface.co/TelegramMessenger/TinyASR (INTEGRATION.md)
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

try:  # pragma: no cover - settings always exists inside the repo
    from config.settings import ASR_DIR as _DEFAULT_ASR_DIR
except Exception:  # pragma: no cover
    _DEFAULT_ASR_DIR = Path("data/tinyasr")

MODELS_JSON_URL = "https://huggingface.co/TelegramMessenger/TinyASR/resolve/main/models.json"
ALLOWED_MODEL_HOSTS = frozenset({"huggingface.co", "cdn-lfs.huggingface.co", "cdn-lfs.hf.co"})
HELPER_CODES = ("tinylid", "tinypar", "silero-vad")

#: Preferred order for the language picker: India first, then English, then the
#: rest in file order. Order only affects the UI, never resolution.
INDIA_LANGUAGE_ORDER = (
    "hi", "mr", "en", "ta", "te", "kn", "ml", "bn", "gu", "pa", "or", "as", "ur", "si",
)

#: Human-readable names used by the UI and documentation.
LANGUAGE_NAMES = {
    "hi": "Hindi", "mr": "Marathi", "en": "English", "ta": "Tamil", "te": "Telugu",
    "kn": "Kannada", "ml": "Malayalam", "bn": "Bengali", "gu": "Gujarati",
    "pa": "Punjabi", "or": "Odia", "as": "Assamese", "ur": "Urdu", "si": "Sinhala",
    "ne": "Nepali", "sa": "Sanskrit", "kok": "Konkani", "sd": "Sindhi",
    "ar": "Arabic", "es": "Spanish", "fr": "French", "de": "German", "ru": "Russian",
    "zh": "Chinese", "ja": "Japanese", "ko": "Korean", "pt": "Portuguese",
    "it": "Italian", "tr": "Turkish", "vi": "Vietnamese", "th": "Thai",
    "id": "Indonesian", "ms": "Malay", "fa": "Persian", "he": "Hebrew",
    "uk": "Ukrainian", "pl": "Polish", "nl": "Dutch", "sv": "Swedish",
    "da": "Danish", "no": "Norwegian", "fi": "Finnish", "cs": "Czech",
    "sk": "Slovak", "ro": "Romanian", "hu": "Hungarian", "el": "Greek",
    "bg": "Bulgarian", "sr": "Serbian", "hr": "Croatian", "sl": "Slovenian",
    "mk": "Macedonian", "bs": "Bosnian", "sq": "Albanian", "hy": "Armenian",
    "ka": "Georgian", "az": "Azerbaijani", "kk": "Kazakh", "ky": "Kyrgyz",
    "uz": "Uzbek", "tg": "Tajik", "tk": "Turkmen", "mn": "Mongolian",
    "my": "Burmese", "km": "Khmer", "lo": "Lao", "am": "Amharic",
    "ku": "Kurdish", "yue": "Cantonese", "af": "Afrikaans", "is": "Icelandic",
    "lt": "Lithuanian", "lv": "Latvian", "et": "Estonian", "be": "Belarusian",
    "tt": "Tatar", "ba": "Bashkir",
}

#: Upper bound for a single model download. The published packs are 28-38 MiB.
MAX_MODEL_BYTES = 96 * 1024 * 1024


class ModelRegistryError(RuntimeError):
    """Raised when the registry cannot read, resolve or fetch a model file."""


def normalize_code(code: str) -> str:
    """Normalise a language code for comparison: ``sr_Latn`` -> ``sr-latn``."""
    return str(code).strip().replace("_", "-").lower()


def base_language(code: str) -> str:
    """The base language of a code: ``uz-Cyrl`` -> ``uz``."""
    return normalize_code(code).split("-")[0]


def display_name(code: str) -> str:
    """Human-readable name for a code (falls back to the raw code)."""
    base = base_language(code)
    name = LANGUAGE_NAMES.get(base, base)
    suffix = normalize_code(code)[len(base):].lstrip("-")
    if not suffix:
        return name
    variant = {"deva": "Devanagari", "latn": "Latin", "cyrl": "Cyrillic",
               "hans": "Simplified", "hant": "Traditional", "hira": "Hiragana",
               "kana": "Katakana", "bokmål": "Bokmål", "nynorsk": "Nynorsk",
               "sorani": "Sorani", "kurmanji": "Kurmanji", "eg": "Egypt",
               "gulf": "Gulf"}.get(suffix, suffix.title())
    return f"{name} ({variant})"


def parse_models_json(payload: Any) -> list[dict[str, Any]]:
    """Validate a decoded ``models.json`` payload and normalise its entries."""
    if not isinstance(payload, list):
        raise ModelRegistryError("models.json must be a JSON array")
    entries: list[dict[str, Any]] = []
    for index, raw in enumerate(payload):
        if not isinstance(raw, dict):
            raise ModelRegistryError(f"models.json entry {index} is not an object")
        languages = raw.get("languages")
        model = raw.get("model")
        version = raw.get("version")
        if (not isinstance(languages, list) or not languages
                or not all(isinstance(code, str) and code.strip() for code in languages)):
            raise ModelRegistryError(f"models.json entry {index} has invalid languages")
        if not isinstance(model, str) or not model.strip():
            raise ModelRegistryError(f"models.json entry {index} has no model URL")
        if not isinstance(version, int) or version < 0:
            raise ModelRegistryError(f"models.json entry {index} has an invalid version")
        entries.append({
            "languages": [code.strip() for code in languages],
            "model": model.strip(),
            "version": int(version),
        })
    return entries


def resolve(entries: Iterable[dict[str, Any]], lib_version: int) -> dict[str, dict[str, Any]]:
    """Map each language code to the newest entry the local library can read.

    Implements the documented rule: for every code keep the entry with the
    highest ``version`` that is ``<= lib_version``; on a tie the earlier entry
    in file order wins. Entries newer than the library are ignored entirely.
    """
    best: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if int(entry["version"]) > int(lib_version):
            continue
        for code in entry["languages"]:
            key = normalize_code(code)
            current = best.get(key)
            if current is None or int(entry["version"]) > int(current["version"]):
                best[key] = {**entry, "code": code}
    return best


def group_languages(best: dict[str, dict[str, Any]],
                    prefer: Iterable[str] = INDIA_LANGUAGE_ORDER) -> list[dict[str, Any]]:
    """Collapse resolved codes into one row per base language for a UI picker.

    Helper models (``tinylid``, ``tinypar``, ``silero-vad``) are skipped. Rows
    list their variants in file order, default variant first, which is what the
    documentation asks a picker to show.
    """
    rows: dict[str, dict[str, Any]] = {}
    for code, entry in best.items():
        if code in HELPER_CODES:
            continue
        base = base_language(code)
        row = rows.setdefault(base, {"code": base, "name": LANGUAGE_NAMES.get(base, base),
                                     "variants": [], "pack": entry["model"],
                                     "version": entry["version"]})
        row["variants"].append(code)
    order = {code: i for i, code in enumerate(normalize_code(c) for c in prefer)}
    return sorted(rows.values(),
                  key=lambda row: (order.get(row["code"], len(order)), row["code"]))


def entry_filename(entry_or_url: str | dict[str, Any]) -> str:
    """Unpacked local file name for an entry, e.g. ``hi-mr-ur.tzf``."""
    url = entry_or_url["model"] if isinstance(entry_or_url, dict) else entry_or_url
    name = Path(urllib.parse.urlparse(url).path).name
    if not name:
        raise ModelRegistryError(f"model URL has no file name: {url}")
    return name[:-3] if name.endswith(".gz") else name


def _checked_model_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ModelRegistryError("model URLs must use https")
    if (parsed.hostname or "").lower() not in ALLOWED_MODEL_HOSTS:
        raise ModelRegistryError(f"refusing to download from unexpected host: {parsed.hostname}")
    return url


@dataclass(frozen=True)
class InstalledModel:
    """A model file present in the local cache."""

    code_or_helper: str
    path: Path
    version: int
    url: str
    sha256: str = ""
    bytes: int = 0


class ModelRegistry:
    """Local cache of TinyASR model files plus their resolution metadata."""

    def __init__(self, root: Path | str | None = None, *, models_url: str = MODELS_JSON_URL,
                 user_agent: str = "DigitalKavach-Research/0.1 (offline scam-detection research)"):
        self.root = Path(root) if root else Path(_DEFAULT_ASR_DIR)
        self.models_url = models_url
        self.user_agent = user_agent
        self.models_dir = self.root / "models"
        self.manifest_path = self.root / "manifest.json"
        self.models_json_path = self.root / "models.json"

    # ------------------------------------------------------------- metadata
    def cached_entries(self) -> list[dict[str, Any]] | None:
        """Entries from the cached ``models.json`` or ``None`` when absent/invalid."""
        try:
            payload = json.loads(self.models_json_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        try:
            return parse_models_json(payload)
        except ModelRegistryError:
            return None

    def models_json_age_hours(self) -> float | None:
        try:
            return max(0.0, (time.time() - self.models_json_path.stat().st_mtime) / 3600.0)
        except OSError:
            return None

    def refresh(self, *, timeout: float = 20.0) -> list[dict[str, Any]]:
        """Download ``models.json`` into the cache (network required)."""
        request = urllib.request.Request(self.models_url, headers={"User-Agent": self.user_agent})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - https allowlist
                raw = response.read(4 * 1024 * 1024 + 1)
        except (urllib.error.URLError, OSError) as exc:
            raise ModelRegistryError(f"could not fetch models.json: {type(exc).__name__}") from exc
        if len(raw) > 4 * 1024 * 1024:
            raise ModelRegistryError("models.json is larger than expected")
        entries = parse_models_json(json.loads(raw.decode("utf-8")))
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.models_json_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        os.replace(tmp, self.models_json_path)
        return entries

    def entries(self, *, max_age_hours: float = 24.0, allow_network: bool = False,
                timeout: float = 20.0) -> list[dict[str, Any]]:
        """Cached entries, refreshed only when stale *and* the network is allowed."""
        cached = self.cached_entries()
        age = self.models_json_age_hours()
        stale = age is None or age >= max_age_hours
        if cached is not None and not (stale and allow_network):
            return cached
        if allow_network:
            try:
                return self.refresh(timeout=timeout)
            except ModelRegistryError:
                if cached is not None:
                    return cached
                raise
        if cached is not None:
            return cached
        raise ModelRegistryError(
            "models.json is not cached; run scripts/fetch_tinyasr_models.py "
            "(or set DK_ASR_ALLOW_DOWNLOAD=1) once while online"
        )

    def resolve_for(self, lib_version: int, *, allow_network: bool = False) -> dict[str, dict[str, Any]]:
        return resolve(self.entries(allow_network=allow_network), lib_version)

    # -------------------------------------------------------------- manifest
    def manifest(self) -> dict[str, Any]:
        try:
            data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write_manifest(self, manifest: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.manifest_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.manifest_path)

    def installed(self) -> dict[str, InstalledModel]:
        """Model files on disk whose recorded version the library may read.

        The manifest is advisory: a file that exists but has no manifest record
        is still reported (with version ``0``) so a hand-copied pack works.
        """
        found: dict[str, InstalledModel] = {}
        manifest = self.manifest()
        if not self.models_dir.is_dir():
            return found
        for path in sorted(self.models_dir.iterdir()):
            if not path.is_file() or path.name.endswith(".tmp"):
                continue
            record = manifest.get(path.name) or {}
            found[path.stem] = InstalledModel(
                code_or_helper=path.stem, path=path,
                version=int(record.get("version", 0) or 0),
                url=str(record.get("url", "") or ""),
                sha256=str(record.get("sha256", "") or ""),
                bytes=int(record.get("bytes", path.stat().st_size) or path.stat().st_size),
            )
        return found

    def path_for(self, entry: dict[str, Any]) -> Path:
        return self.models_dir / entry_filename(entry)

    def helper_path(self, helper: str) -> Path | None:
        """Local path of a helper model (``silero-vad``, ``tinylid``, ``tinypar``)."""
        installed = self.installed()
        for name in (f"{helper}", helper.replace("-", "_"), helper.replace("_", "-")):
            if name in installed:
                return installed[name].path
        if helper == "silero-vad":
            candidate = self.models_dir / "silero_vad.onnx"
            return candidate if candidate.exists() else None
        return None

    # -------------------------------------------------------------- download
    def download(self, entry: dict[str, Any], *, timeout: float = 60.0,
                 max_bytes: int = MAX_MODEL_BYTES, overwrite: bool = False) -> Path:
        """Fetch one ``*.gz`` model, unpack it atomically, record the manifest.

        The archive is streamed to a temporary file, size-capped, gunzipped to a
        second temporary file and only then renamed into place, so an
        interrupted download can never leave a half-written model behind.
        """
        url = _checked_model_url(str(entry["model"]))
        version = int(entry["version"])
        target = self.path_for(entry)
        if target.exists() and not overwrite:
            return target
        self.models_dir.mkdir(parents=True, exist_ok=True)
        request = urllib.request.Request(url, headers={"User-Agent": self.user_agent})
        gz_tmp = Path(tempfile.mkstemp(prefix=".dl-", suffix=".gz", dir=self.models_dir)[1])
        out_tmp = target.with_name(f".tmp-{target.name}")
        digest = hashlib.sha256()
        written = 0
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - https allowlist
                with gz_tmp.open("wb") as handle:
                    while True:
                        chunk = response.read(1024 * 256)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_bytes:
                            raise ModelRegistryError(
                                f"model file exceeds the {max_bytes}-byte download cap")
                        handle.write(chunk)
            if written == 0:
                raise ModelRegistryError("downloaded model file is empty")
            with gz_tmp.open("rb") as src, gzip.open(src, "rb") as gz, out_tmp.open("wb") as dst:
                shutil.copyfileobj(gz, dst, 1024 * 256)
            os.replace(out_tmp, target)
        except (urllib.error.URLError, OSError, gzip.BadGzipFile, EOFError) as exc:
            raise ModelRegistryError(
                f"could not download {target.name}: {type(exc).__name__}") from exc
        finally:
            for leftover in (gz_tmp, out_tmp):
                try:
                    leftover.unlink()
                except OSError:
                    pass
        digest.update(target.read_bytes())
        manifest = self.manifest()
        manifest[target.name] = {
            "url": url,
            "version": version,
            "sha256": digest.hexdigest(),
            "bytes": target.stat().st_size,
            "downloaded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self._write_manifest(manifest)
        return target

    def ensure_language(self, code: str, lib_version: int, *, allow_network: bool = False,
                        with_helpers: bool = True) -> Path:
        """Return a usable pack path for ``code``, downloading it when permitted."""
        best = self.resolve_for(lib_version, allow_network=allow_network)
        key = normalize_code(code)
        entry = best.get(key)
        if entry is None:
            base = base_language(key)
            entry = best.get(base)
        if entry is None:
            raise ModelRegistryError(
                f"no TinyASR pack provides {code!r} for library version {lib_version}")
        target = self.path_for(entry)
        record = self.manifest().get(target.name) or {}
        if target.exists() and int(record.get("version", 0) or 0) <= int(lib_version):
            return target
        if not allow_network:
            raise ModelRegistryError(
                f"model file {target.name} is not installed; run "
                "scripts/fetch_tinyasr_models.py while online")
        path = self.download(entry)
        if with_helpers:
            for helper in ("silero-vad", "tinylid"):
                helper_entry = best.get(helper)
                if helper_entry is not None and not self.path_for(helper_entry).exists():
                    self.download(helper_entry)
        return path


__all__ = [
    "ALLOWED_MODEL_HOSTS", "HELPER_CODES", "INDIA_LANGUAGE_ORDER", "InstalledModel",
    "LANGUAGE_NAMES", "MAX_MODEL_BYTES", "MODELS_JSON_URL", "ModelRegistry",
    "ModelRegistryError", "base_language", "display_name", "entry_filename",
    "group_languages", "normalize_code", "parse_models_json", "resolve",
]
