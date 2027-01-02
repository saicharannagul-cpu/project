# Streamlit scanner UI

The Streamlit interface is a local front end for the existing Digital Kavach `RiskEngine`. It does not implement a second detector or change the CLI.

## Start on Windows PowerShell

From the repository root:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

Streamlit prints a local address (normally `http://localhost:8501`). Open it in your browser. Stop the server with Ctrl+C in the terminal.

## Privacy and safety

- The UI constructs `RiskEngine(log_predictions=False)`, so scans made through this interface do not write prediction-log rows.
- Scan input stays in Streamlit session state only for displaying the latest result. Do not paste passwords, OTPs, PINs or other secrets.
- The detector analyses submitted URLs locally and does not open them.
- The system status view reads metadata and database counts; it does not deserialize model files.
- No verdict is a guarantee — including `SAFE_WITH_SUFFICIENT_EVIDENCE`. Use official channels to verify requests.
- Input is capped at 50,000 characters. Set the `DK_UI_TOKEN` environment variable to require an access token before the UI can be used.

## Voice tab (optional)

The **🎙️ Voice / call recording** tab transcribes a forwarded call or voice note
locally with TinyASR and grades the transcript with the same engine. It is opt-in:
without `libtinyasr` and a downloaded speech pack, the tab shows the exact install
steps instead of failing. Audio is never uploaded; a 25 MB / 300 s cap applies.

Verdict rules are stricter than for text: no transcript means **no verdict**, and
a machine transcript can never reach `SAFE_WITH_SUFFICIENT_EVIDENCE` (it is
downgraded to `UNVERIFIED`). See [the voice-scam guide](TINYASR_VOICE_SCAMS.md).

## Scope

The interface exposes the existing `auto`, `message`, `url` and `qr` engine modes,
plus the optional voice mode described above. Model availability depends on trusted local artifacts under `models/saved/`. If no model artifacts are present, the rule and knowledge-base engine remains available.
