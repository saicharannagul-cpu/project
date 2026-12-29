"""Minimal PII redaction for operator-visible previews (Phase 1, P-01/P-02).

Scope is deliberately narrow: batch stdout/JSONL input previews. Full
indicator-log redaction lands in Phase 2. Patterns cover English, Devanagari
contexts (digits are ASCII in the matched runs) and common Indian formats.

This module must stay dependency-free (stdlib only) so CLI previews never
require the ML stack.
"""
from __future__ import annotations

import re

# 10-digit Indian mobile, optionally with +91 / spaces / dashes.
_phone = re.compile(r"(?<!\d)(?:\+?91[\s\-]?)?[6-9]\d{4}[\s\-]?\d{5}(?!\d)")
_email = re.compile(r"\b[\w.\-]{1,64}@[\w.\-]+\.[A-Za-z]{2,}\b")
# UPI VPA after emails are masked (name@bankpsp has no dotted suffix).
_upi = re.compile(r"\b[\w.\-]{2,}@[A-Za-z]{2,}\b")
# OTP / PIN / CVV values following their keyword (ASCII + Devanagari-adjacent).
_secret_value = re.compile(
    r"(?i)\b(?:otp|one[\- ]time password|verification code|\bpin\b|mpin|"
    r"upi[\- ]?pin|cvv|cvc|password)\b[^\d\u0966-\u096f]{0,12}"
    r"([\d\u0966-\u096f][\d\u0966-\u096f\s\-]{3,11})"
)
_amount = re.compile(r"(?i)(?:rs\.?|inr|\u20b9)\s?\d[\d,]*(?:\.\d{1,2})?")


def redact_text(text: str, *, mask: str = "[REDACTED]") -> str:
    """Replace phone numbers, emails, VPAs, secrets and amounts with ``mask``."""
    if not text:
        return ""
    redacted = _phone.sub(mask, text)
    redacted = _email.sub(mask, redacted)
    redacted = _upi.sub(mask, redacted)

    def _mask_secret(match: re.Match[str]) -> str:
        return match.group(0).replace(match.group(1), mask)

    redacted = _secret_value.sub(_mask_secret, redacted)
    redacted = _amount.sub(mask, redacted)
    return redacted
