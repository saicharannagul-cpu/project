"""PII redaction for operator-visible output and stored logs (Phase 2, P-01).

Covers phone numbers, emails, UPI VPAs, OTP/PIN/CVV/password values, amounts
and government ID shapes (Aadhaar, PAN) in English, Hindi, Marathi and
Hindi-English code-mixed text. Hindi and Marathi both use Devanagari digits
(U+0966-U+096F); ``re``'s ``\\d`` already matches them, and the leading-digit
classes below list both scripts explicitly.

Applied to batch input previews (``main.py``) and to indicator JSON before
it is written to ``prediction_logs`` (``Repository.log_prediction``). Recall
is favoured over precision: an over-masked log is a debugging annoyance, a
leaked OTP is a privacy incident.

This module must stay dependency-free (stdlib only) so CLI previews never
require the ML stack.
"""
from __future__ import annotations

import re

# First digit of a 10-digit Indian mobile: ASCII 6-9 or Devanagari ६-९.
_MOBILE_START = "[6-9६-९]"
# 10-digit Indian mobile, optionally with +91 / spaces / dashes, in ASCII or
# Devanagari digits (+९१ country code included). (re \d matches both scripts.)
_phone = re.compile(
    r"(?<!\d)(?:\+?(?:91|९१)[\s\-]?)?" + _MOBILE_START + r"\d{4}[\s\-]?\d{5}(?!\d)"
)
_email = re.compile(r"\b[\w.\-]{1,64}@[\w.\-]+\.[A-Za-z]{2,}\b")
# UPI VPA after emails are masked (name@bankpsp has no dotted suffix).
_upi = re.compile(r"\b[\w.\-]{2,}@[A-Za-z]{2,}\b")
# 12-digit Aadhaar (continuous or 4-4-4), ASCII or Devanagari digits. Never
# starts with 0/1 (UIDAI numbering); runs before the phone pattern so a
# 12-digit run is masked as one ID.
_aadhaar = re.compile(r"(?<!\d)[2-9२-९]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)")
# PAN: always ASCII uppercase (5 letters, 4 digits, 1 letter).
_pan = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
# OTP / PIN / CVV values following their keyword: English plus Devanagari
# keywords (ओटीपी/पिन/पासवर्ड/सीवीवी/सीव्हीव्ही), ASCII or Devanagari digits.
# Keyword edges use (?<!\w)/(?!\w), not \b: Devanagari vowel signs (e.g. ी)
# are non-word marks, so \b never matches after them.
_secret_value = re.compile(
    r"(?i)(?<!\w)(?:otp|one[\- ]time password|verification code|pin|mpin|"
    r"upi[\- ]?pin|cvv|cvc|password|"
    r"ओटीपी|पिन|पासवर्ड|सीवीवी|सीव्हीव्ही)(?!\w)"
    r"[^\d०-९]{0,12}"
    r"([०-९\d][०-९\d\s\-]{3,11})"
)
# Amounts: Rs/INR/₹/रु/रुपये/रुपए/रुपया + ASCII/Devanagari digits.
_amount = re.compile(
    r"(?i)(?<!\w)(?:rs\.?|inr|₹|रुपये|रुपए|रुपया|रु\.?)"
    r"\s?\d[\d,]*(?:\.\d{1,2})?"
)


def redact_text(text: str, *, mask: str = "[REDACTED]") -> str:
    """Replace phones, emails, VPAs, secrets, amounts and IDs with ``mask``."""
    if not text:
        return ""
    redacted = _aadhaar.sub(mask, text)
    redacted = _phone.sub(mask, redacted)
    redacted = _email.sub(mask, redacted)
    redacted = _upi.sub(mask, redacted)
    redacted = _pan.sub(mask, redacted)

    def _mask_secret(match: re.Match[str]) -> str:
        return match.group(0).replace(match.group(1), mask)

    redacted = _secret_value.sub(_mask_secret, redacted)
    redacted = _amount.sub(mask, redacted)
    return redacted
