"""Phase 1 safety-gate tests: exit criteria for roadmap tasks 1.1-1.14.

Covers the seven-way verdict matrix, bounded batch mode with redaction,
zip-bomb guards, SQL identifier allowlists, eval hash-path integrity, the
single canonical CI workflow, zero-width handling (ADV-09) and UI guardrails.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sqlite3
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

import main as cli
from datasets.redaction import redact_text
from datasets.zip_safety import ZipSafetyError, read_first_matching_member
from detection.evidence_aggregator import VALID_VERDICTS
from detection.risk_engine import RiskEngine

ROOT = Path(__file__).resolve().parents[1]

CBI_SCAM = ("This is CBI. A case is registered against you. Stay on the video call, "
            "do not tell anyone, and transfer the security deposit.")
SB1_SUSPICIOUS = "https://sb1.example/verify"
OFFICIAL_SBI = "https://www.sbi.co.in/"
UNKNOWN_DOMAIN = "https://unlisted-domain-check-92831.com/login"
UPI_QR = "upi://pay?pa=merchant@ybl&am=250&cu=INR"
GENUINE_OTP = "Your OTP is 482913. Never share this code."

VERDICT_MATRIX = [
    ("message", CBI_SCAM, "SCAM"),
    ("url", SB1_SUSPICIOUS, "SUSPICIOUS"),
    ("url", OFFICIAL_SBI, "SAFE_WITH_SUFFICIENT_EVIDENCE"),
    ("message", GENUINE_OTP, "SAFE_WITH_SUFFICIENT_EVIDENCE"),
    ("message", "Hello, how are you?", "UNVERIFIED"),
    ("qr", UPI_QR, "UNVERIFIED"),
    ("url", UNKNOWN_DOMAIN, "INSUFFICIENT_EVIDENCE"),
    ("message", "", "INVALID_INPUT"),
    ("url", "not-a-url", "INVALID_INPUT"),
    ("url", "http://[", "ANALYSIS_FAILED"),
]


@pytest.fixture(scope="module")
def engine():
    return RiskEngine(log_predictions=False)


@pytest.mark.parametrize("input_type,value,expected", VERDICT_MATRIX)
def test_verdict_matrix_pins_exact_seven_way_mapping(engine, input_type, value, expected):
    result = engine.scan(value, input_type)
    assert result.verdict == expected, (
        f"{input_type} {value[:60]!r}: expected {expected}, got {result.verdict} "
        f"({result.risk_score}) {[i['id'] for i in result.matched_indicators]}"
    )


def test_verdict_vocabulary_is_closed_and_current(engine):
    assert set(VALID_VERDICTS) == {
        "SCAM", "SUSPICIOUS", "SAFE_WITH_SUFFICIENT_EVIDENCE", "UNVERIFIED",
        "INSUFFICIENT_EVIDENCE", "INVALID_INPUT", "ANALYSIS_FAILED",
    }
    for input_type, value, _ in VERDICT_MATRIX:
        assert engine.scan(value, input_type).verdict in VALID_VERDICTS


def _write_csv(path: Path, rows: list[str], column: str = "text") -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=[column])
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row})


def _batch_args(input_path: Path, **overrides) -> argparse.Namespace:
    params = {"input": str(input_path), "column": "text", "type": "message",
              "max_rows": 10_000, "max_bytes": 50_000_000,
              "output_jsonl": None, "redact": True}
    params.update(overrides)
    return argparse.Namespace(**params)


def test_batch_stdout_shape_and_summary(tmp_path, capsys):
    csv_path = tmp_path / "in.csv"
    _write_csv(csv_path, ["Hello, how are you?", CBI_SCAM, ""])
    assert cli.cmd_batch(_batch_args(csv_path)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [r["verdict"] for r in payload["results"]] == [
        "UNVERIFIED", "SCAM", "INVALID_INPUT"]
    assert payload["summary"]["scanned"] == 3
    assert payload["summary"]["row_errors"] == 0
    assert payload["summary"]["rows_skipped_over_max_rows"] == 0


def test_batch_max_rows_truncates_with_accounting(tmp_path, capsys):
    csv_path = tmp_path / "in.csv"
    _write_csv(csv_path, ["Hello, how are you?"] * 5)
    assert cli.cmd_batch(_batch_args(csv_path, max_rows=2)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["scanned"] == 2
    assert payload["summary"]["rows_skipped_over_max_rows"] == 3
    assert len(payload["results"]) == 2


def test_batch_streams_jsonl_without_stdout_results(tmp_path, capsys):
    csv_path, out_path = tmp_path / "in.csv", tmp_path / "out.jsonl"
    _write_csv(csv_path, ["Hello, how are you?", CBI_SCAM])
    assert cli.cmd_batch(_batch_args(csv_path, output_jsonl=str(out_path))) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["scanned"] == 2 and "results" not in payload
    lines = out_path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["verdict"] for line in lines] == ["UNVERIFIED", "SCAM"]


def test_batch_rejects_oversize_file(tmp_path, capsys):
    csv_path = tmp_path / "in.csv"
    _write_csv(csv_path, ["Hello, how are you?"])
    assert cli.cmd_batch(_batch_args(csv_path, max_bytes=10)) == 2
    assert "max-bytes" in capsys.readouterr().err


PII_MESSAGE = "Call 98765 43210 about OTP 482913 and pay Rs 5,000 to user@okhdfc now"


def test_batch_redacts_pii_previews_by_default(tmp_path, capsys):
    csv_path = tmp_path / "in.csv"
    _write_csv(csv_path, [PII_MESSAGE])
    assert cli.cmd_batch(_batch_args(csv_path)) == 0
    preview = json.loads(capsys.readouterr().out)["results"][0]["input"]
    assert "[REDACTED]" in preview
    for secret in ("98765", "43210", "482913", "5,000", "user@okhdfc"):
        assert secret not in preview


def test_batch_no_redact_flag_preserves_preview(tmp_path, capsys):
    csv_path = tmp_path / "in.csv"
    _write_csv(csv_path, [PII_MESSAGE])
    assert cli.cmd_batch(_batch_args(csv_path, redact=False)) == 0
    preview = json.loads(capsys.readouterr().out)["results"][0]["input"]
    assert "98765 43210" in preview and "482913" in preview


def test_batch_row_error_does_not_abort_batch(tmp_path, capsys, monkeypatch):
    csv_path = tmp_path / "in.csv"
    _write_csv(csv_path, ["Hello, how are you?", "BOOM", CBI_SCAM])
    original = RiskEngine.scan

    def _flaky(self, value, *args, **kwargs):
        if value == "BOOM":
            raise RuntimeError("simulated row failure")
        return original(self, value, *args, **kwargs)

    monkeypatch.setattr(RiskEngine, "scan", _flaky)
    assert cli.cmd_batch(_batch_args(csv_path)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["scanned"] == 3
    assert payload["summary"]["row_errors"] == 1
    assert payload["results"][1]["error"] == "RuntimeError"
    assert payload["results"][0]["verdict"] == "UNVERIFIED"
    assert payload["results"][2]["verdict"] == "SCAM"


def test_zip_ratio_bomb_is_rejected(tmp_path):
    archive = tmp_path / "bomb.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("big.csv", b"0" * 12_000_000)
    with pytest.raises(ZipSafetyError, match="compression ratio"):
        read_first_matching_member(archive, ".csv")


def test_zip_member_count_cap_is_rejected(tmp_path):
    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for i in range(4):
            zf.writestr(f"part{i}.csv", b"x")
    with pytest.raises(ZipSafetyError, match="members exceeds cap"):
        read_first_matching_member(archive, ".csv", max_members=3)


def test_zip_member_size_cap_is_rejected(tmp_path):
    archive = tmp_path / "big.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("data.csv", b"x" * 100)
    with pytest.raises(ZipSafetyError, match="per-member cap"):
        read_first_matching_member(archive, ".csv", max_member_bytes=10)


def test_zip_happy_path_and_lookup_errors(tmp_path):
    archive = tmp_path / "ok.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("data.csv", b"a,b\n1,2\n")
    name, content = read_first_matching_member(archive, ".csv")
    assert name == "data.csv" and content == b"a,b\n1,2\n"
    with pytest.raises(LookupError):
        read_first_matching_member(archive, ".parquet")
    with pytest.raises(FileNotFoundError):
        read_first_matching_member(tmp_path / "missing.zip", ".csv")


def test_staging_insert_rejects_unknown_and_operator_tables():
    from scripts.update_intelligence import insert_rows

    con = sqlite3.connect(":memory:")
    try:
        with pytest.raises(ValueError, match="unknown table"):
            insert_rows(con, "sqlite_master", [{"name": "x"}])
        with pytest.raises(ValueError, match="unknown table"):
            insert_rows(con, "prediction_logs", [{"id": 1}])
        assert insert_rows(con, "phishing_urls", []) == 0
    finally:
        con.close()


def test_bulk_replace_rejects_unknown_table():
    from types import SimpleNamespace

    from database.repository import bulk_replace

    fake = SimpleNamespace(__tablename__="sqlite_master")
    with pytest.raises(ValueError, match="unknown table"):
        bulk_replace(fake, [{"id": 1}])
    assert bulk_replace(fake, []) == 0


UPDATE_HISTORY_SCHEMA = (
    "CREATE TABLE update_history (id INTEGER PRIMARY KEY, source TEXT, status TEXT,"
    " version TEXT, record_count INTEGER, sha256 TEXT, error TEXT, created_at TEXT)"
)
PREDICTION_LOG_SCHEMA = (
    "CREATE TABLE prediction_logs (id INTEGER PRIMARY KEY, input_type TEXT,"
    " verdict TEXT, created_at TEXT)"
)


def test_update_history_appends_across_updates(tmp_path):
    from scripts.update_intelligence import _append_update_history

    staging = tmp_path / "staging.db"
    with sqlite3.connect(staging) as db:
        db.execute(UPDATE_HISTORY_SCHEMA)
    _append_update_history(staging, "20260101.1", 10)
    _append_update_history(staging, "20260102.1", 12)
    with sqlite3.connect(staging) as db:
        rows = db.execute(
            "SELECT id, version, record_count FROM update_history ORDER BY id").fetchall()
    assert rows == [(1, "20260101.1", 10), (2, "20260102.1", 12)]


def test_preserve_operator_tables_carries_history_into_staging(tmp_path):
    from scripts.update_intelligence import _preserve_operator_tables

    live, staging = tmp_path / "live.db", tmp_path / "staging.db"
    with sqlite3.connect(live) as db:
        db.execute(UPDATE_HISTORY_SCHEMA)
        db.execute(PREDICTION_LOG_SCHEMA)
        db.execute("INSERT INTO update_history VALUES (7,'all','success','v1',5,'','','t')")
        db.execute("INSERT INTO prediction_logs VALUES (3,'message','UNVERIFIED','t')")
    with sqlite3.connect(staging) as db:
        db.execute(UPDATE_HISTORY_SCHEMA)
        db.execute(PREDICTION_LOG_SCHEMA)
    preserved = _preserve_operator_tables(live, staging)
    assert preserved == {"update_history": 1, "prediction_logs": 1}
    with sqlite3.connect(staging) as db:
        assert db.execute("SELECT id, version FROM update_history").fetchall() == [(7, "v1")]
        assert db.execute("SELECT COUNT(*) FROM prediction_logs").fetchone()[0] == 1


def test_eval_model_path_rejects_tampered_artifact(tmp_path, monkeypatch):
    import joblib

    import models.prediction as prediction

    monkeypatch.setattr(prediction, "MODELS", tmp_path)
    payload_path = tmp_path / "good.joblib"
    joblib.dump({"weights": [1, 2, 3]}, payload_path)
    digest = hashlib.sha256(payload_path.read_bytes()).hexdigest()
    (tmp_path / "good.metadata.json").write_text(json.dumps(
        {"training_provenance": {"model_sha256": digest}}), encoding="utf-8")
    assert prediction.load_model("good") == {"weights": [1, 2, 3]}
    payload_path.write_bytes(b"tampered-bytes")
    assert prediction.load_model("good") is None
    assert prediction.load_model("missing") is None


def test_single_canonical_test_workflow_with_audits():
    workflows = ROOT / ".github" / "workflows"
    assert (workflows / "tests.yml").exists()
    assert not (workflows / "python-tests.yml").exists()
    canonical = (workflows / "tests.yml").read_text(encoding="utf-8")
    assert "pip_audit" in canonical and "gitleaks" in canonical
    training = (workflows / "train-models.yml").read_text(encoding="utf-8")
    assert "category" in training and "fail-on-gaps" in training
    for yml in sorted(workflows.glob("*.yml")):
        for line in yml.read_text(encoding="utf-8").splitlines():
            if "pip install" in line:
                assert "--require-hashes" in line, f"{yml.name}: {line.strip()}"


def test_zero_width_set_is_shared_with_rule_engine():
    from datasets.preprocessing import ZERO_WIDTH_CHARS
    from detection.imported_rule_engine import ZERO_WIDTH

    assert ZERO_WIDTH_CHARS == "\u200b\u200c\u200d\ufeff"
    assert set(ZERO_WIDTH) == {ord(c) for c in ZERO_WIDTH_CHARS}
    assert all(v is None for v in ZERO_WIDTH.values())


def test_zero_width_input_is_normalised_before_analysis():
    from datasets.preprocessing import normalize_message

    assert normalize_message("Your o\u200btp is 482913") == "Your otp is 482913"


def test_zero_width_does_not_change_engine_verdict(engine):
    clean = "Urgent: your office meeting starts in 10 minutes. Please join."
    obfuscated = "Urg\u200bent: your office meeting starts in 10 minutes. Please join."
    assert engine.scan_message(obfuscated).verdict == "INSUFFICIENT_EVIDENCE"
    assert engine.scan_message(obfuscated).verdict == engine.scan_message(clean).verdict


def test_ui_token_gate_defaults_open_and_enforces_when_set(monkeypatch):
    from app import is_ui_authorized

    monkeypatch.delenv("DK_UI_TOKEN", raising=False)
    assert is_ui_authorized(None) is True
    monkeypatch.setenv("DK_UI_TOKEN", "s3cret-token")
    assert is_ui_authorized("s3cret-token") is True
    assert is_ui_authorized("wrong-token") is False
    assert is_ui_authorized(None) is False


def test_ui_input_cap_matches_engine_limits():
    from app import UI_MAX_INPUT_CHARS
    from detection.risk_engine import MAX_MESSAGE_CHARS, MAX_QR_CHARS

    assert UI_MAX_INPUT_CHARS == MAX_MESSAGE_CHARS == MAX_QR_CHARS == 50_000


def test_status_reports_database_error_without_crashing(capsys):
    assert cli.cmd_status(argparse.Namespace(strict=False)) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["expected_models"] == ["url_model", "message_model", "brand_model",
                                       "category_model"]
    assert "database_error" in info and "engine_version" in info


def test_status_strict_fails_without_runtime_models(capsys, monkeypatch):
    import models.prediction as prediction

    monkeypatch.setattr(prediction, "load_model", lambda name: None)
    assert cli.cmd_status(argparse.Namespace(strict=True)) == 3
    info = json.loads(capsys.readouterr().out)
    assert info["strict_ready"] is False


def test_train_models_exposes_fail_on_gaps_flag():
    import subprocess

    completed = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "train_models.py"), "--help"],
        capture_output=True, text=True, timeout=120, cwd=ROOT,
    )
    assert completed.returncode == 0
    assert "--fail-on-gaps" in completed.stdout


def test_redact_text_masks_indian_pii_formats():
    text = "Call 9876543210, email help@example.com, VPA user@okhdfc, OTP 482913, Rs 5,000."
    redacted = redact_text(text)
    assert redacted.count("[REDACTED]") >= 5
    for secret in ("9876543210", "help@example.com", "user@okhdfc", "482913", "5,000"):
        assert secret not in redacted
    assert redact_text("") == ""


def test_batch_exposes_bounded_defaults():
    parser_text = (ROOT / "main.py").read_text(encoding="utf-8")
    assert re.search(r"--max-rows.*default=10_000", parser_text)
    assert re.search(r"--max-bytes.*default=50_000_000", parser_text)
    assert "dest=\"redact\", action=\"store_false\"" in parser_text
