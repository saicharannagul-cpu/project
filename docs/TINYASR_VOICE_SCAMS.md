# Voice-scam scanning with TinyASR

Digital Kavach analyses **text, links, QR/UPI payloads** and now, optionally,
**voice**. This document explains what
[TinyASR](https://huggingface.co/TelegramMessenger/TinyASR) is, how it is wired
into Digital Kavach, what the result means, and where the limits are.

> **Status:** development / validation build. The integration is covered by
> automated tests, but Digital Kavach has **no human-reviewed Hindi/Marathi audio
> benchmark** yet. Treat voice verdicts as assistive evidence, not as a
> certification of fraud or of safety.

---

## 1. Why an ASR model belongs in a scam detector

Most Indian fraud that matters is spoken, not typed:

- "digital arrest" video calls where a fake CBI/police officer reads a script,
- fake bank/RBI/KYC officers asking for an OTP or a "verification" transfer,
- loan-recovery and job-offer calls,
- WhatsApp voice notes with a payment or credential request.

The existing detector is strong on the *language* of fraud - urgency, authority
impersonation, OTP/credential requests, payment redirection, link lures - because
it holds 594 explainable rules and an optional local ML model. All it needs is the
text. TinyASR supplies that text **on the device**, so a forwarded call recording
becomes analysable without uploading anything to a cloud ASR service.

That is the whole design: **speech in, existing evidence pipeline out.** No new
detector logic is duplicated, and no verdict is invented from audio alone.

---

## 2. What TinyASR is

| Property | Value |
|---|---|
| Publisher / licence | Telegram Messenger - **Apache-2.0** (code, INT4 models and float32 checkpoints) |
| Architecture | Quantised **INT4 Zipformer/"Zapformer"** acoustic model + token-level decoder |
| Coverage | 75 languages / scripts in 38 speech packs, one code per recognition |
| Size | ~28-38 MiB per pack (gzipped), ~100-120 MiB RAM when loaded |
| Extra models | `silero-vad` (~2 MiB, finds speech), `tinylid` (~4 MiB, spoken-language ID), `tinypar` (~0.7 MiB, paragraphs) |
| Runtime | Rust library with a **C API**; SIMD kernels for ARM/x86-64; WebAssembly build; no other dependencies |
| Output | Words with timings, punctuation, capitalisation, end-of-turn probability, paragraph breaks |
| Speed (upstream) | ~120x realtime on Apple M5 Pro (4 threads), ~60x in Chrome, ~39x on a Galaxy Z Fold7 |

Two usable modes: **live streaming** (partial text while the microphone runs) and
**whole-file second pass** (more accurate, fixed-cost decoding with `beam=4`).
Digital Kavach uses the second pass, because a forwarded recording is a file, not
a live microphone.

Audio contract, always: **mono, 16 kHz, float32 in [-1, 1]**. `tinyasr` requires
**exactly one language code per recognition** - it never guesses a language
itself; `tinylid` does the guessing when you ask it to.

---

## 3. How it works inside Digital Kavach

```
┌───────────────┐   bytes (≤25 MB, ≤300 s)
│ call / voice  │──────────────┐
│ recording     │              ▼
└───────────────┘      detection/asr/audio.py
                       • format sniffing (WAV → stdlib, else soundfile, else ffmpeg)
                       • downmix to mono, reject NaN/inf, clip to [-1,1]
                       • resample to 16 kHz (polyphase; linear fallback)
                                │  float32 @16 kHz
                                ▼
                       detection/asr/transcriber.py
                       • pick language pack (models.json resolution, version rule)
                       • optional tinylid language detection (≥0.4 to accept)
                       • tinyasr_file_new / push / next / finish
                                │  transcript + word timings + language
                                ▼
                       detection/voice_detector.py  (honesty layer)
                       • empty/unavailable/failed transcript → NO VERDICT
                       • SAFE_WITH_SUFFICIENT_EVIDENCE → UNVERIFIED
                                │  transcript text
                                ▼
                       detection/message_detector.py  (unchanged)
                       594 rules + URL/UPI extraction + optional local ML
                                │
                                ▼
                       RiskEngine → evidence aggregation → 7-way verdict
```

### File map

| File | Responsibility |
|---|---|
| `detection/asr/audio.py` | decode/validate/normalise untrusted audio to 16 kHz mono float32; enforce byte + duration caps |
| `detection/asr/model_registry.py` | parse `models.json`, apply the documented **version rule**, download + gunzip atomically, record a manifest |
| `detection/asr/tinyasr_binding.py` | `ctypes` binding to `tinyasr.h` / `tinylid.h` (`load`, `file_*`, `lang`, `set_threads`) |
| `detection/asr/transcriber.py` | language policy, model-handle cache (~120 MiB each), status reporting, never-raise `Transcript` results |
| `detection/voice_detector.py` | transcript → detector hand-off + verdict-safety policy + JSON report |
| `scripts/fetch_tinyasr_models.py` | the only networked step: fetch `models.json` and unpack packs into `data/tinyasr/` |
| `app.py` | Streamlit tab **🎙️ Voice / call recording** |
| `main.py voice` | CLI equivalent, JSON output, exit code 3 when no verdict is produced |
| `tests/test_tinyasr_voice.py` | 37 tests over resolution, download atomicity, audio normalisation, status, verdict policy, CLI and UI |

### The version rule (important)

Every entry in `models.json` carries `languages`, `model` and a `version`, where
`version` is the **lowest** `tinyasr_version()` allowed to read that file.
Digital Kavach resolves **per code**, not per file:

> For each language code, use the entry with the highest `version` that is
> `<= tinyasr_version()`. Ignore newer entries completely.

So after a library upgrade a new `ta` pack can be picked up while `en` keeps
using the older file it shares with `ru`. This is implemented in
`model_registry.resolve()` and unit-tested against the upstream example.

---

## 4. Install on your machine

Voice scanning is **optional and additive**: without these steps every
text/URL/QR scan behaves exactly as before, and the UI shows the missing pieces.

### Step 1 - build the native library (once)

```bash
git clone https://github.com/dkaraush/tinyasr.git
cd tinyasr
cargo build --release --features c-api
# Linux:   target/release/libtinyasr.so
# macOS:   target/release/libtinyasr.dylib
# Windows: target/release/tinyasr.dll
export DK_TINYASR_LIB="$PWD/target/release/libtinyasr.so"
```

Requires a [Rust toolchain](https://rustup.rs). Digital Kavach loads the shared
object with `ctypes`; there is no Python wheel and no build step in `pip`.

### Step 2 - fetch speech packs (once, online)

```bash
python scripts/fetch_tinyasr_models.py --languages hi,mr,en    # ~30 MB per pack
python scripts/fetch_tinyasr_models.py --india --dry-run       # see the plan first
python scripts/fetch_tinyasr_models.py --list                  # catalogue, no download
```

Files land in `data/tinyasr/` (override with `DK_TINYASR_DIR`); `models.json` is
cached with the packs so later scans never need the network. Downloads are
HTTPS-only, host-allowlisted to `huggingface.co`, size-capped per file, gunzipped
to a temporary file and renamed into place, so an interrupted fetch cannot leave
a half-written model behind.

### Step 3 - check it

```bash
python main.py status          # look at the "voice_asr" block
```

```json
"voice_asr": {
  "available": true,
  "library_version": 10,
  "installed_packs": ["hi-mr-ur.tzf", "silero_vad.onnx", "tinylid.bin"],
  "languages": [{"code": "hi", "name": "Hindi", "installed": true, "...": "..."}]
}
```

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `DK_TINYASR_LIB` | auto-search | path to `libtinyasr` |
| `DK_TINYASR_DIR` | `data/tinyasr` | model cache (`models/`, `manifest.json`, `models.json`) |
| `DK_ASR_MAX_SECONDS` | `300` | reject longer recordings |
| `DK_ASR_MAX_UPLOAD_MB` | `25` | reject larger uploads before decoding |
| `DK_ASR_THREADS` | `4` | worker threads for the model |
| `DK_ASR_LANGUAGE` | `auto` | default language when the caller does not pick one |
| `DK_ASR_ALLOW_DOWNLOAD` | `0` | allow the UI/transcriber to fetch a missing pack |

Optional extras for non-WAV containers:

```bash
python -m pip install soundfile     # MP3 / OGG / FLAC / float WAV via libsndfile
# or install ffmpeg and make sure it is on PATH (M4A/AAC/AMR/WEBM)
```

---

## 5. Choosing the language

`tinyasr` takes **one** language per recognition and never guesses. Digital
Kavach therefore does the following:

1. **User picked a language** (UI dropdown or `--lang hi`) → that exact code is
   passed, including variants such as `hi-Deva` or `mr-Deva`.
2. **Auto mode** → `tinylid` runs on up to 30 s of audio with the installed base
   languages as candidates, and the most likely candidate is accepted only when
   its probability is **≥ 0.4** (the threshold the upstream web demo uses at the
   end of a recording). Below that, the first installed Indian-language pack is
   used and the ambiguity is written into the report's `notes`.
3. Detection failure or no speech → fall back to the user's choice, and say so.

Language packs and upstream accuracy on 16 kHz read speech (FLEURS / Common
Voice 17 WER %, lower is better) for the packs Indian users need most:

| Pack | Languages | Size | FLEURS | Common Voice |
|---|---|---|---|---|
| `hi-mr-ur.tzf` | Hindi, Marathi, Urdu (Devanagari variants too) | 30.4 MiB | hi 10.4 · mr 18.2 · ur 13.1 | hi 10.8 · mr 18.1 · ur 13.3 |
| `ta-te-kn-ml.tzf` | Tamil, Telugu, Kannada, Malayalam | 37.0 MiB | ta 25.0 · te 21.2 · kn 19.0 · ml 18.7 | ta 28.6 · te 36.3 · ml 33.6 |
| `bn.tzf` | Bengali | 34.2 MiB | 14.4 | 9.9 |
| `gu-bn-pa-si-or-as.tzf` | Gujarati, Punjabi, Odia, Assamese, Sinhala | 35-37 MiB | gu 17.6 · pa 16.6 · or 19.7 · as 19.5 | pa 17.0 · or 24.4 |
| `en-ru-uk.tzf` | English (+ Russian, Ukrainian) | 31.9 MiB | 7.8 | 11.6 |

Notes that matter in practice:

- **Hinglish is not a TinyASR language.** Code-switched speech ("aapka account
  block ho jayega, please OTP share karein") is decoded by one Indic or the
  English model, and the other half usually degrades. Pick Hindi for mostly-Hindi
  calls; the rules still fire on the recognisable halves ("OTP", "block",
  "account"), but the transcript is noisier.
- **8 kHz telephone audio is upsampled**, not magically improved. Narrow-band
  calls and heavy compression increase WER; keep recordings as clean as possible.
- Fanget-style background noise and multiple speakers hurt accuracy; Silero VAD
  at least discards silence and music.

---

## 6. Footprint (MB) and running it on a phone

### 6.1 What the integration itself adds

The Python side is small: **~135 KB** of code, docs and tests (1,871 lines), and
**no model binary is stored in Git** - packs live in `data/tinyasr/`, which is
git-ignored. Sizes below are either measured here or taken from the TinyASR
model card (`~`, documented sizes); unpacked disk sizes are estimates because
the `.gz` is streamed and deleted after unpacking.

| Component | Download (once) | On disk | Peak RAM |
|---|---|---|---|
| Python integration (`detection/asr/`, `voice_detector.py`, script, tests) | - | **135 KB** (measured) | ~0 |
| `libtinyasr` shared object, per ABI | - | a few MB - **measure after `cargo build`** (strip/LTO makes it smaller) | shared with the pack |
| `hi-mr-ur.tzf` (Hindi, Marathi, Urdu) | 30.4 MiB | ~35 MB (est.) | ~120 MB |
| `silero_vad.onnx` | ~2 MiB | ~2 MB | ~10 MB |
| `tinylid.bin` (spoken-language ID) | ~4 MiB | ~4 MB | ~5 MB |
| `tinypar.tpar` (paragraphs, optional) | ~0.7 MiB | <1 MB | small |

**Typical single-language install (Hindi + Marathi + Urdu, the common Indian
case):**

| | Value |
|---|---|
| Download once | **~37 MiB** |
| Disk after install | **~45 MB** (pack + VAD + tinylid + tinypar, `.gz` removed) |
| RAM while transcribing | **~125-135 MB** (one pack loaded; the handle is freed on eviction) |
| RAM if two packs are cached | up to ~240 MB - set `DK_ASR_MODEL_CACHE=1` on phones |

**Every Indian-language pack** (needed only for multi-lingual deployments):

| Pack | Languages | Download |
|---|---|---|
| `hi-mr-ur.tzf` | Hindi, Marathi, Urdu | 30.4 MiB |
| `ta-te-kn-ml.tzf` | Tamil, Telugu, Kannada, Malayalam | 37.0 MiB |
| `bn.tzf` | Bengali | 34.2 MiB |
| `gu-bn-pa-si-or-as.tzf` | Gujarati, Punjabi, Odia, Assamese, Sinhala | 36.5 MiB |
| `en-ru-uk.tzf` | English (+ Russian, Ukrainian) | 31.9 MiB |
| helpers | VAD + tinylid + tinypar | ~6.7 MiB |
| **total** | | **~177 MiB download / ~200 MB disk** |

Peak RAM does not grow with that total: only the packs actually loaded count.

### 6.2 The detector is the larger number

Measured install on the machine that built this feature: `numpy` 41 MB, `scipy`
107 MB, `scikit-learn` 46 MB, `pandas` 77 MB, `streamlit` 38 MB, `sqlalchemy`
27 MB - roughly **337 MB of Python dependencies** for the engine as shipped.
That is why "install Digital Kavach on a phone" is a deployment decision, not a
copy of one folder: the ASR is the cheap part, the Python engine is the heavy
part.

### 6.3 Four ways to get voice scanning onto a phone

| Option | Phone footprint | Where the audio goes | Effort |
|---|---|---|---|
| **A. Phone browser -> Streamlit on your laptop/PC** (works today) | **0 MB** on the phone | to *your* host over the LAN - never to a cloud | none; set `DK_UI_TOKEN` before exposing it |
| **B. PWA with the TinyASR WebAssembly build** (`web/` upstream) | **~31-38 MB** cached once in browser storage, then offline | stays on the phone; only the transcript text is sent to the Python API | medium |
| **C. Native Android/iOS app** with `libtinyasr` + one pack, detector over an API | **~40-50 MB** app growth (pack + helpers + `.so` per ABI); or on-demand packs | stays on the phone | medium (JNI bridge + API) |
| **D. Termux all-in-one demo** | several hundred MB (Python + Rust toolchain + deps) | on the phone | only for developers |

**Option C build commands** (Android; iOS uses `aarch64-apple-ios` and links the
static `libtinyasr.a`):

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo build --release --features c-api --target aarch64-linux-android
# link target/aarch64-linux-android/release/libtinyasr.a through a small JNI bridge,
# ship include/tinyasr.h + include/tinylid.h, and add the pack as an asset
```

Packaging notes that carry over from this integration:

- **ABI splits**: `arm64-v8a` covers essentially all current Android phones;
  ship `armeabi-v7a` only if you must.
- **Do not bundle every pack**: download on demand with the `models.json` +
  `version` + SHA-256 logic already implemented in
  `detection/asr/model_registry.py`; use Play Asset Delivery / an iOS asset
  download for the first language.
- **Memory**: one pack (~120 MB) fits comfortably on a 4 GB phone; keep
  `DK_ASR_MODEL_CACHE=1` and give it 2-4 big-core threads
  (`tinyasr_set_threads`; upstream recommends pinning to the big cores).
- **Battery/time**: with ~20-40x realtime on phone-class ARM, a 2-minute call
  transcribes in roughly 3-6 s.

**Recommendation:** for evaluation today use Option A (nothing to install). For a
shipped app, use Option B or C so the speech never leaves the device, and keep
the rule engine either behind an API or port it separately - it is the part that
determines the real mobile footprint.

## 7. What the URLs and commands look like

### Streamlit UI

`streamlit run app.py` → tab **🎙️ Voice / call recording** → choose the spoken
language (or auto) → upload the recording → **Transcribe and analyse**. The page
shows the verdict, the risk dimensions and matched evidence exactly as for text,
plus the **full local transcript with word timings** and a caveat banner.

### CLI

```bash
python main.py voice --input data/raw/call.wav --lang hi --progress --no-log
```

```json
{
  "input_type": "audio",
  "asr": {
    "status": "ok",
    "language": "hi", "language_name": "Hindi",
    "language_auto_detected": false,
    "model_pack": "hi-mr-ur.tzf", "library_version": 10,
    "audio_duration_s": 42.1, "elapsed_s": 1.8, "real_time_factor": 23.4,
    "notes": ["resampled 44100 Hz to 16000 Hz"]
  },
  "transcript": "aapka KYC expire ho raha hai, is link par OTP daaliye",
  "verdict": "SCAM",
  "risk_score": 88.0,
  "transcript_derived": true,
  "risk": { "matched_indicators": ["..."], "recommended_action": "..." }
}
```

Exit codes: `0` a verdict was produced, `3` no verdict (ASR missing, no speech,
decode failure), `2` bad arguments/file. The report is always JSON, so a script
can distinguish "not analysed" from "analysed and safe-ish".

### Python

```python
from detection.risk_engine import RiskEngine
from detection.voice_detector import scan_audio

engine = RiskEngine(log_predictions=False)
report = scan_audio(engine, Path("call.wav").read_bytes(),
                    filename="call.wav", language="hi")
print(report["verdict"], report["transcript"])
```

---

## 8. How to read a voice verdict

The transcript is graded by the **same** detector, thresholds and evidence
aggregation as text (`thresholds-v1-29.9-70.0`), with three deliberate
differences:

| Situation | Reported as | Why |
|---|---|---|
| Text detector says `SCAM` / `SUSPICIOUS` | unchanged | Erring toward caution is correct: verify through official channels. A spoken digital-arrest script ("CBI officer... transfer 50,000... do not tell anyone") now reaches `SCAM` because the transcript carries the amount and the secrecy demand |
| Text detector says `SAFE_WITH_SUFFICIENT_EVIDENCE` | **`UNVERIFIED`** + `asr_adjustment` | A machine transcript cannot *prove* legitimacy; a dropped "not" or an invented word would become a false assurance |
| No speech, decode failure, model missing | **no verdict at all** (`asr.status`) | "Could not analyse" must never be read as "safe" |

Additional things a voice verdict does **not** tell you:

- **Who called.** There is no speaker verification, no caller-ID checks and no
  voice-clone detection. `sender_authenticity` stays unassessed.
- **Whether the recording is genuine or AI-generated.** Deepfake audio detection
  is out of scope here.
- **Whether a real bank officer would never say that.** Rules encode scam
  patterns, not bank policy.
- **Full accuracy for code-switched or 8 kHz audio** (see §5).

The transcript is always displayed next to the verdict so a human can check the
evidence - that is the intended workflow, not an afterthought.

---

## 9. Privacy and security properties

- **No cloud inference, no telemetry.** Audio, transcripts and verdicts stay in
  process memory; the UI writes no prediction-log row for scans.
- **One explicit networked step.** Only `scripts/fetch_tinyasr_models.py` (or an
  opt-in `DK_ASR_ALLOW_DOWNLOAD=1`) touches the network. Scanning works offline
  once the packs are cached.
- **Download hardenings:** HTTPS-only, host allowlist (`huggingface.co`), 96 MiB
  per-file cap, temp-file + atomic rename, SHA-256 and version recorded in
  `manifest.json` (the manifest is also used to reject a pack newer than the
  installed library).
- **Input bounds:** default 25 MB / 300 s per recording, sample-rate and channel
  validation, NaN/inf scrubbing, clipping to [-1, 1]. Decoding never follows a
  link or opens a URL found in the file.
- **Subprocess safety:** the optional ffmpeg fallback runs a fixed argv with
  `pipe:0`/`pipe:1` - no shell, no path interpolation from user input.
- **Model files are data, not code** - a corrupt pack makes `tinyasr_load`
  return an error (the header guarantees no crash), which is surfaced as
  `status: "failed"` with the library's reason.

---

## 10. Performance expectations

| Machine | Typical second-pass speed |
|---|---|
| Apple Silicon, 4 threads | ~100x realtime |
| Modern x86-64 laptop, 4 threads | ~30-60x realtime |
| Phone-class ARM big cores | ~20-40x realtime |

So a 2-minute call usually transcribes in a few seconds. Costs to keep in mind:

- Each loaded pack holds **~100-120 MiB RAM**; Digital Kavach caches at most two
  and frees them on eviction.
- Model load takes a moment on first use, which is why the UI caches the
  transcriber for the process lifetime (`st.cache_resource`).
- `tinyasr_set_threads` splits the heavy steps; more threads than fast cores
  does not help (steps wait for the slowest task).

---

## 11. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| "libtinyasr not found" | library not built / not on the search path | build with `--features c-api`, set `DK_TINYASR_LIB` |
| "missing symbols ...; rebuild with `--features c-api`" | library built without the C API | rebuild with the feature |
| "no speech model pack is installed" | only `models.json` cached | `python scripts/fetch_tinyasr_models.py --languages hi,mr,en` |
| "Silero VAD is not installed" | `silero_vad.onnx` missing | re-run the fetch script (it always pulls the helpers) |
| "could not decode the audio: ... soundfile / ffmpeg" | MP3/M4A/AMR/OGG without a decoder | `pip install soundfile` or install ffmpeg, or convert to WAV |
| "audio is 412.3s long; the scan limit is 300s" | long recording | trim to the suspicious segment or raise `DK_ASR_MAX_SECONDS` |
| "TinyASR rejected language 'xx'" | pack does not contain that code | the error lists the pack's codes; fetch the right pack |
| Transcript is fluent but wrong | noisy audio / code-switching / wrong language | re-run with the language picked manually; read the transcript, not just the verdict |
| `status: "no_speech"` | silence, music, or VAD found nothing | check the recording; this is **not** a safe verdict |
| Very slow first scan | model load | expected; later scans reuse the loaded pack |

---

## 12. Validation status and honest limits

- Upstream WER numbers in §5 come from the TinyASR model card (FLEURS, Common
  Voice 17). They are **read-speech benchmarks**, not Indian scam-call accuracy.
- Digital Kavach has **no reviewed Hindi/Marathi/Hinglish audio corpus** in this
  repository. The voice path inherits whatever validation the text detector has
  (`docs/RELEASE_READINESS.md`) plus the caveats above.
- The automated tests cover plumbing, policy and failure handling - they do not
  and cannot prove detection accuracy.
- A `SAFE_WITH_SUFFICIENT_EVIDENCE` result is unreachable from audio by design.
  Every other verdict is a prompt to verify, never a guarantee.

---

## 13. Licensing and attribution

- **TinyASR** (library, INT4 runtime models, float32 checkpoints): Apache-2.0 -
  see the [model card](https://huggingface.co/TelegramMessenger/TinyASR) and
  [github.com/dkaraush/tinyasr](https://github.com/dkaraush/tinyasr).
- Training data is primarily **YODAS v3** (ESPnet, **CC BY 3.0**), a corpus of
  Creative-Commons YouTube audio. Keep the attribution when redistributing model
  files.
- **Silero VAD**: MIT (used by `tinyasr` for speech detection).
- Model files are **not** committed to this repository; they are fetched into
  `data/tinyasr/` (git-ignored) on each machine. Review upstream terms before
  redistribution or commercial deployment.

---

## 14. Tests

```bash
python -m pytest tests/test_tinyasr_voice.py -q      # 37 tests, no library/network needed
python -m pytest tests/test_streamlit_app.py -q      # UI still starts without TinyASR
```

Covered: the version rule (including "ignore newer"), code normalisation,
language grouping/ordering, malformed `models.json`, URL allowlist rejection,
atomic gunzip + manifest SHA-256, oversize rejection with no partial file,
cache-only mode never calling the network, 16-bit/24-bit/stereo/44.1 kHz WAV
normalisation, size/duration caps, actionable decoder errors, missing-library
errors, word-JSON parsing, status reporting with and without models, the
transcript→verdict hand-off, the SAFE→UNVERIFIED downgrade, "no verdict without
text", transcriber ownership/close, fetch planning and dedupe, CLI exit codes,
and the Streamlit helpers.
