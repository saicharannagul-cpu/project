"""Evidence aggregation for the Digital Kavach architecture (Phase 1: 7-way verdicts).

Classifier scores are not calibrated fraud probabilities. This component
preserves evidence and uncertainty and owns the final verdict mapping.

Verdict vocabulary (threshold set ``THRESHOLD_VERSION``):
  SCAM                        score >= SCAM_MIN (strong corroborated evidence)
  SUSPICIOUS                  SAFE_MAX < score < SCAM_MIN
  SAFE_WITH_SUFFICIENT_EVIDENCE
                              low score + benign context (official-domain
                              allowlist or genuine-service wording)
  INSUFFICIENT_EVIDENCE       low score with sub-threshold risk indicators
  UNVERIFIED                  low score with no risk indicators either way
  INVALID_INPUT               nothing analysable was provided (empty input or
                              unparseable URL/host)
  ANALYSIS_FAILED             a detector raised; no safety conclusion available

A model/detector failure is never interpreted as low risk, and an absence of
indicators is never presented as proof of safety.
"""
from __future__ import annotations
import json
import warnings
from dataclasses import dataclass, asdict
from math import isfinite
from pathlib import Path
from typing import Any, Iterable

# Compiled-in fallback. The signed file config/thresholds.json is the source
# of truth at runtime; these defaults apply only when it is missing or its
# signature does not verify (fail-safe: an attacker without the release key
# cannot shift decision boundaries). tests/test_phase2_trust.py asserts the
# fallback stays in sync with the committed signed file.
_DEFAULT_SAFE_MAX = 29.9
_DEFAULT_SCAM_MIN = 70.0
_DEFAULT_THRESHOLD_VERSION = "thresholds-v1-29.9-70.0"
THRESHOLDS_PATH = Path(__file__).resolve().parents[1] / "config" / "thresholds.json"


@dataclass(frozen=True)
class ThresholdSet:
    version: str
    safe_max: float
    scam_min: float
    source: str  # "signed-file" | "defaults"
    verified: bool


def load_thresholds(
    path: Path | None = None, *, trusted_keys_dir: Path | None = None
) -> ThresholdSet:
    """Load the verdict threshold set, verifying its detached signature.

    Returns the signed file's values only when the sidecar verifies against
    the trusted keys; anything else (missing file, bad signature, schema
    violation, version/value drift) falls back to the compiled defaults.
    """
    defaults = ThresholdSet(
        _DEFAULT_THRESHOLD_VERSION, _DEFAULT_SAFE_MAX, _DEFAULT_SCAM_MIN,
        "defaults", False,
    )
    target = Path(path) if path else THRESHOLDS_PATH
    try:
        raw = target.read_bytes()
    except OSError:
        return defaults
    try:
        record = json.loads(raw.decode("utf-8"))
        version = str(record["threshold_version"])
        safe_max = float(record["safe_max"])
        scam_min = float(record["scam_min"])
    except (ValueError, TypeError, KeyError, UnicodeDecodeError):
        warnings.warn(f"{target.name}: invalid schema; using compiled thresholds")
        return defaults
    if not (isfinite(safe_max) and isfinite(scam_min) and 0.0 <= safe_max < scam_min <= 100.0):
        warnings.warn(f"{target.name}: incoherent bounds; using compiled thresholds")
        return defaults
    if version != f"thresholds-v1-{safe_max}-{scam_min}":
        warnings.warn(f"{target.name}: version/value drift; using compiled thresholds")
        return defaults
    from models.signing import verify_file

    verdict = verify_file(target, trusted_keys_dir=trusted_keys_dir)
    if not verdict.valid:
        warnings.warn(
            f"{target.name}: signature {verdict.status} ({verdict.detail}); "
            "using compiled thresholds"
        )
        return defaults
    return ThresholdSet(version, safe_max, scam_min, "signed-file", True)


_LOADED = load_thresholds()
SAFE_MAX = _LOADED.safe_max
SCAM_MIN = _LOADED.scam_min
THRESHOLD_VERSION = _LOADED.version

VALID_VERDICTS = (
    "SCAM",
    "SUSPICIOUS",
    "SAFE_WITH_SUFFICIENT_EVIDENCE",
    "UNVERIFIED",
    "INSUFFICIENT_EVIDENCE",
    "INVALID_INPUT",
    "ANALYSIS_FAILED",
)

#: Signal groups that describe the input rather than fraud risk. They are
#: preserved in evidence output but never push a verdict out of UNVERIFIED.
NON_RISK_GROUPS = frozenset({
    "payment_intent",
    "sender_authenticity",
    "input",
    "input_error",
})


@dataclass(frozen=True)
class AggregationResult:
    risk_score: float
    verdict: str
    evidence_groups: list[str]
    model_outputs: dict[str, Any]
    calibration_status: dict[str, str]
    uncertainty: list[str]
    explanation: str
    verdict_basis: dict[str, Any] = None  # type: ignore[assignment]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class EvidenceAggregator:
    """Single final-decision boundary; never double-count detector signals."""

    @staticmethod
    def _valid_score(value: Any) -> float | None:
        try:
            score = float(value)
        except (TypeError, ValueError):
            return None
        if not isfinite(score) or score < 0.0 or score > 1.0:
            return None
        return round(score, 6)

    def aggregate(self, *, risk_score: float, input_type: str,
                  signals: Iterable[Any], details: dict[str, Any],
                  positive_allowlist: bool = False) -> AggregationResult:
        score = float(risk_score)
        if not isfinite(score):
            raise ValueError("risk_score must be finite")
        score = round(max(0.0, min(100.0, score)), 2)
        signal_list = list(signals)
        groups = sorted({str(getattr(s, "group", "unknown"))
                         for s in signal_list
                         if float(getattr(s, "weight", 0.0)) > 0})
        risk_groups = sorted({group for group in groups
                              if group not in NON_RISK_GROUPS})
        has_error = any(str(getattr(s, "id", "")) == "ERROR_HANDLED"
                        for s in signal_list)
        guards = details.get("legitimate_context_guards") or []
        benign_context = ("allowlist" if positive_allowlist
                          else ("guards" if guards else "none"))
        embedded = details.get("embedded_specialist_outputs", [])
        embedded_url_scores = [self._valid_score(item.get("url_model_score"))
                               for item in embedded if isinstance(item, dict)]
        embedded_brand_scores = [self._valid_score(item.get("brand_model_score"))
                                 for item in embedded if isinstance(item, dict)]
        embedded_url_scores = [value for value in embedded_url_scores if value is not None]
        embedded_brand_scores = [value for value in embedded_brand_scores if value is not None]
        direct_url_score = (self._valid_score(details.get("ml_score"))
                            if input_type in {"url", "domain"} else None)
        direct_brand_score = self._valid_score(
            details.get("domain_brand_model_score", details.get("brand_model_score"))
        )
        model_outputs = {
            "url_model": direct_url_score if direct_url_score is not None else
                (max(embedded_url_scores) if embedded_url_scores else None),
            "message_model": self._valid_score(details.get("ml_score"))
                if input_type == "message" else None,
            "brand_model": direct_brand_score if direct_brand_score is not None else
                (max(embedded_brand_scores) if embedded_brand_scores else None),
            "category_model": details.get("category_prediction"),
        }
        calibration_status = {
            name: ("unavailable_or_not_applicable" if output is None else "uncalibrated_signal")
            for name, output in model_outputs.items()
        }
        uncertainty = [
            "Model scores are specialist signals, not calibrated real-world fraud probabilities"
        ]
        for name, output in model_outputs.items():
            if output is None:
                uncertainty.append(f"{name}: unavailable or not applicable")
        if model_outputs["category_model"] is not None:
            uncertainty.append(
                "category_model predicts a scam category; category alone is not evidence that the input is fraudulent"
            )
        if not any(getattr(s, "group", "") == "verified_threat_intelligence"
                   and float(getattr(s, "weight", 0.0)) > 0 for s in signal_list):
            uncertainty.append("No exact verified-threat-intelligence match was established")

        if has_error:
            verdict = "ANALYSIS_FAILED"
            score = 0.0
            reason = "a detector reported ERROR_HANDLED; no conclusion is available"
        elif details.get("valid") is False:
            verdict = "INVALID_INPUT"
            score = 0.0
            reason = "input carried no analysable content (empty or unparseable)"
        elif score >= SCAM_MIN:
            verdict = "SCAM"
            reason = f"score {score:.2f} >= SCAM threshold {SCAM_MIN}"
        elif score > SAFE_MAX:
            verdict = "SUSPICIOUS"
            reason = f"score {score:.2f} above low-risk ceiling {SAFE_MAX}"
        elif benign_context != "none":
            verdict = "SAFE_WITH_SUFFICIENT_EVIDENCE"
            reason = f"low score with benign context ({benign_context})"
        elif score > 0.0 or risk_groups:
            verdict = "INSUFFICIENT_EVIDENCE"
            reason = "sub-threshold risk indicators are inconclusive"
            uncertainty.append("Weak indicators were observed but do not establish a verdict")
        else:
            verdict = "UNVERIFIED"
            reason = "no risk indicators and no benign context either way"
        verdict_basis = {
            "threshold_version": THRESHOLD_VERSION,
            "safe_max": SAFE_MAX,
            "scam_min": SCAM_MIN,
            "positive_groups": groups,
            "risk_groups": risk_groups,
            "benign_context": benign_context,
            "reason": reason,
        }
        explanation = (
            f"Final verdict {verdict} from bounded risk score {score:.2f}/100 "
            f"({THRESHOLD_VERSION}). "
            "The score is an evidence-ranking aid, not a calibrated probability of fraud. "
            "Specialist model outputs are retained separately to prevent double-counting."
        )
        return AggregationResult(score, verdict, groups, model_outputs,
                                 calibration_status, uncertainty, explanation,
                                 verdict_basis)
