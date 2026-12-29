"""Phase 2 (task 2.6): PII redaction units (en/hi/mr/hi-en) + log wiring."""
from __future__ import annotations

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from datasets.redaction import redact_text


# (input, secret that must not survive)
RECALL_CASES = [
    # English phones / emails / UPI / OTP / amounts / IDs.
    ("Call +91 98765 43210 now", "+91 98765 43210"),
    ("Call 9876543210 now", "9876543210"),
    ("mail me at user@example.com", "user@example.com"),
    ("pay to merchant@okhdfcbank now", "merchant@okhdfcbank"),
    ("Your OTP is 771204. Never share", "771204"),
    ("Enter UPI PIN 123456 to continue", "123456"),
    ("Pay Rs 1,500 immediately", "Rs 1,500"),
    ("Pay \u20b9500 now", "\u20b9500"),
    ("Aadhaar 2345 6789 0123 verify", "2345 6789 0123"),
    ("PAN ABCDE1234F required", "ABCDE1234F"),
    # Hindi (Devanagari script + digits).
    ("कृपया ९८७६५४३२१० पर कॉल करें", "९८७६५४३२१०"),
    ("आपका ओटीपी ४५६७८९ है", "४५६७८९"),
    ("रुपये ५०० भरा", "रुपये ५००"),
    ("आधार २३४५६७८९०१२३ सत्यापित करें", "२३४५६७८९०१२३"),
    # Marathi.
    ("पिन टाका 9876", "9876"),
    ("सीव्हीव्ही 321 शेअर करा", "321"),
    ("रु. 1500 पाठवा", "रु. 1500"),
    # Hindi-English code-mixed.
    ("upi pin 1234 द्या", "1234"),
    ("OTP ४५६७ share karo", "४५६७"),
]


@pytest.mark.parametrize("text,secret", RECALL_CASES)
def test_redaction_recall(text, secret):
    out = redact_text(text)
    assert secret not in out
    assert "[REDACTED]" in out


@pytest.mark.parametrize("text", [
    "Call 1930 helpline",
    "cybercrime.gov.in",
    "order 12345 shipped",
    "Mars 500 mission",
    "Your OTP is required shortly",  # keyword without a value: nothing to mask
])
def test_redaction_precision(text):
    assert redact_text(text) == text


def test_redact_empty():
    assert redact_text("") == ""


def test_log_prediction_redacts_indicators(tmp_path, monkeypatch):
    """Indicator JSON is redacted before it reaches prediction_logs (P-01)."""
    from contextlib import contextmanager

    import database.repository as repo
    from database.models import Base, PredictionLog

    engine = create_engine(f"sqlite:///{tmp_path / 'log.sqlite3'}")
    Base.metadata.create_all(engine)

    @contextmanager
    def _tmp_session():
        with Session(engine) as session:
            yield session
            session.commit()

    monkeypatch.setattr(repo, "get_session", _tmp_session)
    indicators = [{"id": "x", "description": "OTP 991122 sent to 9876543210"}]
    repo.Repository().log_prediction("message", "SCAM", 80.0, 0.9, indicators,
                                     "none", kb_version="1.0.0",
                                     threat_snapshot_version="s1")
    with Session(engine) as session:
        row = session.scalars(select(PredictionLog)).one()
        assert "991122" not in row.indicators_json
        assert "9876543210" not in row.indicators_json
        assert "[REDACTED]" in row.indicators_json
        assert row.kb_version == "1.0.0"
        assert row.threat_snapshot_version == "s1"
    engine.dispose()
