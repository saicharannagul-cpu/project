"""Regression tests for message-detection coverage gaps.

Context: a textbook "digital arrest" script ("This is CBI officer... transfer
50000... do not tell anyone") scored 21.6 and came back INSUFFICIENT_EVIDENCE,
and a Hinglish "refund -> scan QR -> enter UPI PIN" message scored 30.0. Both
carried every element the curated critical patterns (IN-DA-001, IN-UPI-001)
require, but the *_payment_ indicator only matched literal phrases such as
"transfer the amount" - real scripts name an amount.

The fix adds structured (regex) indicators for amount-bearing demands and the QR
wording used in real chats, while keeping the negation guard so genuine warnings
("do not transfer 5000 to anyone") are not treated as scam evidence.
"""
from __future__ import annotations

import pytest

from detection.risk_engine import RiskEngine
from features.text_features import load_kb, match_indicators

DIGITAL_ARREST_EN = (
    "This is CBI officer Sharma. A warrant is issued against you. Stay on video call "
    "and transfer 50000 to verify your account, do not tell anyone."
)
DIGITAL_ARREST_HI = (
    "यह सीबीआई है, आपके खिलाफ मनी लॉन्ड्रिंग का मामला दर्ज है। वीडियो कॉल पर बने रहें, "
    "किसी को न बताएं और नाम साफ करने के लिए सिक्योरिटी डिपॉजिट जमा करें।"
)
HINGLISH_UPI = (
    "Sir aapko refund chahiye? Is QR ko scan karo aur UPI PIN daalo, "
    "2500 rupees credit ho jayenge."
)
LEGIT_OTP = "Your OTP for login is 771204. Do not share this code with anyone. - HDFC Bank"


def _verdict(text: str) -> dict:
    return RiskEngine(log_predictions=False).scan(text, "message").as_dict()


def _groups(text: str) -> set[str]:
    return {hit.group for hit in match_indicators(text)}


@pytest.mark.parametrize("text", [
    "transfer 50000 to verify your account",
    "please pay Rs 5,000 as the processing charge",
    "send ₹2,500 to release the parcel",
    "transfer the money and stay on the call",
    "रक्कम ट्रांसफर करा",
])
def test_amount_bearing_demands_register_as_payment_evidence(text):
    assert "payment" in _groups(text)


@pytest.mark.parametrize("text", [
    "Do not transfer 5000 to anyone claiming to be from the bank.",
    "We never ask you to send money to a new account.",
    "किसी को भी 50000 रुपये ट्रांसफर न करें, धोखाधड़ी हो सकती है।",
])
def test_warnings_about_transfers_are_not_scam_evidence(text):
    """A negation in the same clause keeps a benign warning benign."""
    assert "payment" not in _groups(text)


def test_malformed_indicator_regex_is_ignored():
    kb = {"indicator_library": [
        {"id": "broken", "group": "payment", "weight": 2.0, "any_of": [], "regex": ["("]},
        {"id": "fine", "group": "credential", "weight": 2.0,
         "any_of": ["upi pin"], "regex": []},
    ], "patterns": []}
    hits = match_indicators("enter your upi pin now", kb)
    assert [hit.id for hit in hits] == ["fine"]


def test_digital_arrest_script_is_graded_as_scam():
    for text in (DIGITAL_ARREST_EN, DIGITAL_ARREST_HI):
        result = _verdict(text)
        assert result["verdict"] in {"SCAM", "SUSPICIOUS"}, result
        assert result["risk_score"] >= 60, result["risk_score"]
        assert "pattern_IN-DA-001" in {i["id"] for i in result["matched_indicators"]}


def test_hinglish_upi_collect_trap_is_not_downgraded_to_unverified():
    result = _verdict(HINGLISH_UPI)
    assert result["verdict"] in {"SCAM", "SUSPICIOUS"}, result
    assert "pattern_IN-UPI-001" in {i["id"] for i in result["matched_indicators"]}


def test_genuine_otp_notice_stays_safe_with_sufficient_evidence():
    result = _verdict(LEGIT_OTP)
    assert result["verdict"] == "SAFE_WITH_SUFFICIENT_EVIDENCE"
    assert result["risk_score"] == 0.0


@pytest.mark.parametrize("text", [
    "Please transfer 5000 to my account for the rent, thanks.",
    "Kal meeting 4 baje hai, please on time aa jaana.",
    "Your salary of 45000 has been credited to your account.",
])
def test_ordinary_amounts_do_not_raise_a_verdict(text):
    result = _verdict(text)
    # A genuine credit notice may reach SAFE_WITH_SUFFICIENT_EVIDENCE through the
    # legitimate-context guard; what matters is that no risk evidence appears.
    assert result["verdict"] in {"UNVERIFIED", "SAFE_WITH_SUFFICIENT_EVIDENCE"}, result
    assert result["risk_score"] == 0.0


def test_knowledge_base_matches_its_builder():
    """The checked-in KB must stay in sync with scripts/build_knowledge_base.py."""
    import scripts.build_knowledge_base as builder

    saved = {item["id"]: item for item in load_kb()["indicator_library"]}
    built = {item["id"]: item for item in builder.INDICATORS}
    for indicator_id, indicator in built.items():
        if indicator_id not in saved:
            continue
        assert saved[indicator_id].get("regex") == indicator.get("regex")
        assert set(indicator["any_of"]) <= set(saved[indicator_id]["any_of"]), indicator_id
    # The explicit real-world phrase additions must survive a rebuild.
    for indicator_id, phrases in builder.EXTRA_INDICATOR_PHRASES.items():
        assert set(phrases) <= set(saved[indicator_id]["any_of"]), indicator_id


def test_voice_transcript_of_a_digital_arrest_call_reaches_a_scam_verdict():
    """The reason the voice feature exists: spoken scripts must be graded."""
    from detection.voice_detector import scan_audio

    class FakeTranscriber:
        def status(self):
            from detection.asr.transcriber import ASRStatus
            return ASRStatus(available=True, reasons=[], lib_version=10)

        def decode_and_transcribe(self, data, *, filename="", language=None, beam=0, progress=None):
            from detection.asr.transcriber import TRANSCRIPT_OK, Transcript
            return None, Transcript(status=TRANSCRIPT_OK, text=DIGITAL_ARREST_EN.lower(),
                                    language="en", language_name="English", pack="en-ru-uk.tzf")

        def close(self):
            pass

    report = scan_audio(RiskEngine(log_predictions=False), b"RIFF....",
                        filename="call.wav", transcriber=FakeTranscriber())
    assert report["verdict"] in {"SCAM", "SUSPICIOUS"}, report
    assert report["transcript_derived"] is True


# ---------------------------------------------------------------------------
# Electricity-disconnection / APK-delivery scam (MSEDCL style)
# ---------------------------------------------------------------------------

MSEDCL_APK_EN = (
    "MSEDCL Notice: Your electricity connection will be disconnected today due to an "
    "unpaid bill. Download the updated billing application and complete payment "
    "immediately: https://maha-bill-update.example/bill.apk"
)
MSEDCL_APK_HI = (
    "बिजली विभाग सूचना: बकाया बिल के कारण आपका बिजली कनेक्शन आज काट दिया जाएगा। "
    "अपडेटेड बिलिंग ऐप डाउनलोड करें और तुरंत भुगतान करें http://msedcl-bill.top/app.apk"
)


@pytest.mark.parametrize("text", [MSEDCL_APK_EN, MSEDCL_APK_HI])
def test_electricity_disconnection_apk_scam_is_graded_as_scam(text):
    """A utility threat plus an installable file is the current Android-trojan lure."""
    result = _verdict(text)
    assert result["verdict"] == "SCAM", result
    ids = {item["id"] for item in result["matched_indicators"]}
    assert "pattern_IN-ELEC-001" in ids
    assert "embedded_downloadable_file_in_path" in ids


@pytest.mark.parametrize("text", [
    "Your electricity bill of Rs 1,240 for January has been generated. Pay through the "
    "official MSEDCL app or https://www.mahadiscom.in. No disconnection is scheduled.",
    "Aapka order kal deliver hoga, koi payment pending nahi hai.",
])
def test_utility_and_hinglish_messages_do_not_false_positive(text):
    """"unpaid bill"/".apk" wording must not raise risk on ordinary messages."""
    result = _verdict(text)
    assert result["risk_score"] == 0.0, result
    assert result["verdict"] in {"UNVERIFIED", "SAFE_WITH_SUFFICIENT_EVIDENCE"}


def test_hinglish_aapka_is_not_read_as_an_apk_link():
    from features.text_features import match_indicators

    hits = match_indicators("aapka account update ho gaya hai, apka bill aa gaya")
    assert all(hit.id != "remote_access" for hit in hits)
