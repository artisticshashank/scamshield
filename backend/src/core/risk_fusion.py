"""Evidence-aware risk fusion and the unified scan-result contract.

An empty rule-evidence list means that the rule engine has no positive
evidence; it is not a benign or negative rule score. In that case the rules
signal is omitted from fusion so it cannot suppress an otherwise available
signal. When rule evidence exists, the configured weighted blend is preserved.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
import math
from typing import Any, Mapping
from uuid import uuid4

from .feature_extraction import analyze_url_context, extract_features
from .ml_classifier import MLResult, URLClassifier
from .normalization import NormalizedURL, normalize_url
from .rule_engine import RuleEvidence, evaluate_rules


class SignalStatus(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    NOT_IMPLEMENTED = "not_implemented"
    FAILED = "failed"


@dataclass(frozen=True)
class SignalResult:
    """A signal plus explicit execution state."""

    status: SignalStatus
    value: object | None = None
    score: float | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "value": _serialize(self.value),
            "score": self.score,
            "error": self.error,
        }


@dataclass(frozen=True)
class FusionWeights:
    """Starting product weights; these are not calibrated weights."""

    rules: float = 0.30
    ml: float = 0.30
    reputation: float = 0.25
    domain_intelligence: float = 0.15
    redirect: float = 0.10

    def __post_init__(self) -> None:
        if any(weight < 0 for weight in asdict(self).values()):
            raise ValueError("Fusion weights cannot be negative")
        if sum(asdict(self).values()) <= 0:
            raise ValueError("At least one fusion weight must be positive")


@dataclass(frozen=True)
class VerdictThresholds:
    suspicious: float = 30.0
    dangerous: float = 50.0

    def __post_init__(self) -> None:
        if not 0 <= self.suspicious < self.dangerous <= 100:
            raise ValueError("Thresholds must satisfy 0 <= suspicious < dangerous <= 100")


@dataclass(frozen=True)
class ScoreBreakdown:
    final_score: float
    rule_score: float | None
    ml_score: float | None
    reputation_score: float | None
    domain_intelligence_score: float | None
    redirect_score: float | None
    weighted_contributions: dict[str, float]
    available_signal_weights: dict[str, float]
    unavailable_signals: list[str]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class FusionResult:
    risk_score: float
    verdict: str
    recommendation: str
    score_breakdown: ScoreBreakdown

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ScanResult:
    """Stable backend contract for future UI, API, and forensic consumers."""

    scan_id: str
    input_type: str
    original_input: str
    normalized_urls: list[dict[str, object]]
    verdict: str
    risk_score: float
    recommendation: str
    rule_result: SignalResult
    ml_result: SignalResult
    shap_result: SignalResult
    reputation_result: SignalResult
    domain_intelligence_result: SignalResult
    redirect_result: SignalResult
    triggered_rules: list[dict[str, object]]
    evidence: list[dict[str, object]]
    score_breakdown: ScoreBreakdown
    engine_metadata: dict[str, object]
    timestamp: str
    version: str = "0.1.0"

    def to_dict(self) -> dict[str, object]:
        result = asdict(self)
        for name in (
            "rule_result",
            "ml_result",
            "shap_result",
            "reputation_result",
            "domain_intelligence_result",
            "redirect_result",
        ):
            result[name] = getattr(self, name).to_dict()
        result["score_breakdown"] = self.score_breakdown.to_dict()
        return _serialize(result)


DEFAULT_WEIGHTS = FusionWeights()
DEFAULT_THRESHOLDS = VerdictThresholds()


def normalize_rule_score(evidence: list[RuleEvidence]) -> float:
    """Convert bounded rule contributions to a 0-100 score."""

    total = max(0.0, sum(float(item.contribution) for item in evidence))
    return _clamp(100.0 * (1.0 - math.exp(-total / 40.0)))


def ml_score(result: MLResult) -> float:
    """Convert the unchanged ML probability to the fusion scale."""

    return _clamp(float(result.phishing_probability) * 100.0)


def fuse_signals(
    *,
    rule_evidence: list[RuleEvidence] | None = None,
    ml_result: MLResult | None = None,
    reputation: SignalResult | None = None,
    domain_intelligence: SignalResult | None = None,
    redirect: SignalResult | None = None,
    weights: FusionWeights = DEFAULT_WEIGHTS,
    thresholds: VerdictThresholds = DEFAULT_THRESHOLDS,
) -> FusionResult:
    """Fuse available signals without treating absent rule evidence as negative.

    An explicit empty ``rule_evidence`` list represents an available rule
    evaluation with no triggered evidence. The rules channel is therefore
    omitted from the numeric fusion rather than contributing a zero score.
    Non-empty rule evidence continues to use the existing availability-aware
    weighted blend.
    """

    rules_have_evidence = bool(rule_evidence)
    signals: dict[str, tuple[float | None, float, SignalStatus]] = {
        "rules": (
            normalize_rule_score(rule_evidence) if rules_have_evidence else None,
            weights.rules,
            SignalStatus.AVAILABLE if rules_have_evidence else SignalStatus.UNAVAILABLE,
        ),
        "ml": (ml_score(ml_result) if ml_result is not None else None, weights.ml,
               SignalStatus.AVAILABLE if ml_result is not None else SignalStatus.UNAVAILABLE),
        "reputation": _scored_signal(reputation, weights.reputation),
        "domain_intelligence": _scored_signal(domain_intelligence, weights.domain_intelligence),
        "redirect": _scored_signal(redirect, weights.redirect),
    }
    available = {
        name: (score, weight)
        for name, (score, weight, status) in signals.items()
        if status == SignalStatus.AVAILABLE and score is not None
    }
    denominator = sum(weight for _, weight in available.values())
    if denominator == 0:
        final_score = 0.0
    else:
        final_score = _clamp(
            sum(score * weight for score, weight in available.values()) / denominator
        )
    contributions = {
        name: _clamp(score * weight / denominator) if denominator else 0.0
        for name, (score, weight) in available.items()
    }
    unavailable = [name for name, (_, _, status) in signals.items() if status != SignalStatus.AVAILABLE]
    verdict, recommendation = classify_risk(final_score, thresholds)
    return FusionResult(
        risk_score=final_score,
        verdict=verdict,
        recommendation=recommendation,
        score_breakdown=ScoreBreakdown(
            final_score=final_score,
            rule_score=signals["rules"][0],
            ml_score=signals["ml"][0],
            reputation_score=signals["reputation"][0],
            domain_intelligence_score=signals["domain_intelligence"][0],
            redirect_score=signals["redirect"][0],
            weighted_contributions=contributions,
            available_signal_weights={
                name: weight for name, (_, weight) in available.items()
            },
            unavailable_signals=unavailable,
        ),
    )


def classify_risk(
    score: float, thresholds: VerdictThresholds = DEFAULT_THRESHOLDS
) -> tuple[str, str]:
    score = _clamp(score)
    if score >= thresholds.dangerous:
        return "dangerous", "Do not open this link or provide credentials."
    if score >= thresholds.suspicious:
        return "suspicious", "Verify the sender and destination before continuing."
    return "safe", "Proceed with normal caution."


def build_scan_result(
    original_input: str,
    *,
    classifier: URLClassifier | None = None,
    shap_result: object | SignalResult | None = None,
    reputation: SignalResult | None = None,
    domain_intelligence: SignalResult | None = None,
    redirect: SignalResult | None = None,
    input_type: str = "url",
    scan_id: str | None = None,
    weights: FusionWeights = DEFAULT_WEIGHTS,
    thresholds: VerdictThresholds = DEFAULT_THRESHOLDS,
) -> ScanResult:
    """Run the currently available local pipeline without future integrations."""

    normalized = normalize_url(original_input)
    features = extract_features(normalized)
    rules = evaluate_rules(normalized, features)
    ctx = analyze_url_context(normalized, features)
    ml = classifier.predict_one(normalized) if classifier is not None else None
    fusion = fuse_signals(
        rule_evidence=rules,
        ml_result=ml,
        reputation=reputation or not_implemented_signal(),
        domain_intelligence=domain_intelligence or not_implemented_signal(),
        redirect=redirect or not_implemented_signal(),
        weights=weights,
        thresholds=thresholds,
    )
    adjusted_score, adjustment_reason = _apply_security_context(
        fusion.risk_score,
        rules=rules,
        ml_score_value=fusion.score_breakdown.ml_score,
        reputation=reputation,
        redirect=redirect,
        ctx=ctx,
    )
    verdict, recommendation = classify_risk(adjusted_score, thresholds)
    breakdown = ScoreBreakdown(
        final_score=adjusted_score,
        rule_score=fusion.score_breakdown.rule_score,
        ml_score=fusion.score_breakdown.ml_score,
        reputation_score=fusion.score_breakdown.reputation_score,
        domain_intelligence_score=fusion.score_breakdown.domain_intelligence_score,
        redirect_score=fusion.score_breakdown.redirect_score,
        weighted_contributions=fusion.score_breakdown.weighted_contributions,
        available_signal_weights=fusion.score_breakdown.available_signal_weights,
        unavailable_signals=fusion.score_breakdown.unavailable_signals,
    )
    narrative = _build_human_explanation(
        normalized=normalized,
        verdict=verdict,
        score=adjusted_score,
        rules=rules,
        ml_score_value=breakdown.ml_score,
        reputation=reputation,
        ctx=ctx,
        adjustment_reason=adjustment_reason,
    )
    return ScanResult(
        scan_id=scan_id or str(uuid4()),
        input_type=input_type,
        original_input=original_input,
        normalized_urls=[normalized.to_dict()],
        verdict=verdict,
        risk_score=adjusted_score,
        recommendation=recommendation,
        rule_result=SignalResult(SignalStatus.AVAILABLE, [item.to_dict() for item in rules],
                                 breakdown.rule_score),
        ml_result=(
            SignalResult(SignalStatus.AVAILABLE, ml.to_dict(), breakdown.ml_score)
            if ml is not None
            else SignalResult(SignalStatus.UNAVAILABLE)
        ),
        shap_result=(
            shap_result
            if isinstance(shap_result, SignalResult)
            else SignalResult(SignalStatus.AVAILABLE, _serialize(shap_result))
            if shap_result is not None
            else SignalResult(SignalStatus.UNAVAILABLE, error="SHAP explanation was not run")
        ),
        reputation_result=reputation or not_implemented_signal(),
        domain_intelligence_result=domain_intelligence or not_implemented_signal(),
        redirect_result=redirect or not_implemented_signal(),
        triggered_rules=[item.to_dict() for item in rules],
        evidence=[item.to_dict() for item in rules],
        score_breakdown=breakdown,
        engine_metadata={
            "normalization": "available",
            "feature_extraction": "available",
            "rule_engine": "available",
            "ml_classifier": "available" if classifier is not None else "not_run",
            "shap": "explanatory_only",
            "fusion_weights_are_calibrated": False,
            "destination_host": normalized.hostname,
            "is_trusted_domain": bool(ctx["is_trusted_domain"]),
            "trusted_domain": ctx["trusted_domain"],
            "userinfo_decoy": ctx["userinfo_decoy"],
            "embedded_trusted_domain": ctx["embedded_trusted_domain"],
            "matched_typosquat": list(ctx["matched_typosquat"]) if isinstance(ctx["matched_typosquat"], tuple) else None,
            "score_adjustment_reason": adjustment_reason,
            **narrative,
        },
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


def _apply_security_context(
    base_score: float,
    *,
    rules: list[RuleEvidence],
    ml_score_value: float | None,
    reputation: SignalResult | None,
    redirect: SignalResult | None,
    ctx: dict[str, object],
) -> tuple[float, str | None]:
    """Prevent weak rules from hiding strong phishing and avoid official-site false positives."""
    rule_ids = {item.rule_id for item in rules}
    rep_malicious = (
        reputation is not None
        and reputation.status == SignalStatus.AVAILABLE
        and reputation.score is not None
        and reputation.score >= 50.0
    )
    redirect_risky = (
        redirect is not None
        and redirect.status == SignalStatus.AVAILABLE
        and redirect.score is not None
        and redirect.score >= 50.0
    )

    if rep_malicious:
        return max(base_score, 90.0), "Flagged by external URL reputation feed."

    if "URL_RESERVED_INVALID_TLD" in rule_ids:
        return 100.0, "Reserved .invalid domain cannot be a legitimate public website."

    # Verified official domain with zero triggered security rules and no bad reputation/redirect.
    if ctx["is_trusted_domain"] and not rule_ids and not redirect_risky:
        capped = min(base_score, 12.0)
        if capped < base_score:
            return (
                capped,
                f"Adjusted downward because '{ctx['trusted_domain']}' is a verified official domain with no suspicious URL tricks.",
            )
        return capped, None

    # Critical deception rules must not be diluted by missing/weak signals.
    if rule_ids & {"URL_USERINFO_TRICK", "URL_TYPOSQUAT_DOMAIN", "URL_EMBEDDED_DOMAIN_SPOOF"}:
        floor = 84.0
        if base_score < floor:
            return floor, "Elevated due to high-confidence domain deception/impersonation."

    if "URL_BRAND_IMPERSONATION" in rule_ids:
        if (
            rule_ids & {
                "URL_CREDENTIAL_KEYWORDS",
                "URL_PAYMENT_KEYWORDS",
                "URL_URGENCY_KEYWORDS",
                "URL_SUSPICIOUS_TLD",
                "URL_NO_HTTPS",
                "URL_PUNYCODE",
            }
            or (ml_score_value is not None and ml_score_value >= 55.0)
        ):
            floor = 78.0
            if base_score < floor:
                return floor, "Elevated due to brand impersonation combined with phishing cues."
        elif base_score < 58.0:
            return 58.0, "Elevated due to known brand name used on an unofficial domain."

    if "URL_IP_HOST" in rule_ids and rule_ids & {
        "URL_CREDENTIAL_KEYWORDS",
        "URL_PAYMENT_KEYWORDS",
        "URL_URGENCY_KEYWORDS",
        "URL_NO_HTTPS",
    }:
        floor = 74.0
        if base_score < floor:
            return floor, "Elevated because a raw IP address is combined with insecure/login cues."

    if "URL_PUNYCODE" in rule_ids and rule_ids & {
        "URL_CREDENTIAL_KEYWORDS",
        "URL_PAYMENT_KEYWORDS",
        "URL_URGENCY_KEYWORDS",
        "URL_BRAND_IMPERSONATION",
    }:
        floor = 76.0
        if base_score < floor:
            return floor, "Elevated because encoded lookalike characters appear with account/login cues."

    if "URL_SUSPICIOUS_TLD" in rule_ids and rule_ids & {
        "URL_CREDENTIAL_KEYWORDS",
        "URL_PAYMENT_KEYWORDS",
        "URL_URGENCY_KEYWORDS",
    }:
        floor = 64.0
        if base_score < floor:
            return floor, "Elevated because a high-risk domain ending is paired with phishing keywords."

    # A standalone URL shortener hides its destination — treat as suspicious (not confirmed dangerous)
    # unless external reputation or redirect analysis flags the target.
    if rule_ids == {"URL_SHORTENER"} and not redirect_risky:
        if base_score > 48.0:
            return 48.0, "Shortened links hide the final destination; marked suspicious until safely expanded or verified."
        return max(base_score, 38.0), "Shortened links hide the final destination; verify the sender before opening."

    # Weak context-only rules (HTTP / long URL) should not suppress a very strong ML phishing hit.
    weak_only = bool(rule_ids) and rule_ids <= {"URL_NO_HTTPS", "URL_EXCESSIVE_LENGTH"}
    if weak_only and ml_score_value is not None and ml_score_value >= 75.0:
        floor = _clamp(ml_score_value * 0.85)
        if base_score < floor:
            return floor, "Prevented low-severity context rule from diluting a high-confidence ML alert."

    return base_score, None


def _build_human_explanation(
    *,
    normalized: NormalizedURL,
    verdict: str,
    score: float,
    rules: list[RuleEvidence],
    ml_score_value: float | None,
    reputation: SignalResult | None,
    ctx: dict[str, object],
    adjustment_reason: str | None,
) -> dict[str, object]:
    """Produce concise, non-technical reasons and tailored safety advice."""
    reasons: list[str] = []
    tips: list[str] = []
    rule_ids = {item.rule_id for item in rules}
    host = normalized.hostname

    if ctx["is_trusted_domain"] and verdict == "safe":
        reasons.append(f"Matches the verified official domain '{ctx['trusted_domain']}' over encrypted HTTPS.")
        reasons.append("No phishing tricks (hidden '@' redirects, lookalike spelling, or IP hosts) were found.")
        if normalized.path and any(w in normalized.path.lower() for w in ("login", "signin", "account", "checkout")):
            reasons.append("Login or checkout pages are normal on official domains.")
        tips.append("Still check your browser address bar matches the exact spelling before entering passwords.")
        tips.append("Be cautious of unexpected attachments or user-submitted content hosted on trusted platforms.")
        return {
            "plain_english_summary": f"This link points to the official '{ctx['trusted_domain']}' domain and shows no structural scam tricks.",
            "key_reasons": reasons,
            "safety_tips": tips,
        }

    # Put highest-severity rule explanations first.
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    ordered_rules = sorted(
        (item for item in rules if item.score > 0),
        key=lambda item: (severity_rank.get(item.severity, 9), -item.score),
    )
    for item in ordered_rules[:4]:
        reasons.append(item.explanation)

    if ml_score_value is not None:
        if ml_score_value >= 75.0:
            reasons.append(f"The text-pattern ML model rated this URL structure as strongly phishing-like ({ml_score_value:.0f}%).")
        elif ml_score_value >= 45.0:
            reasons.append(f"The text-pattern ML model spotted some suspicious URL patterns ({ml_score_value:.0f}%).")
        elif not reasons and verdict == "safe":
            reasons.append(f"The text-pattern ML model rated this URL pattern as low risk ({ml_score_value:.0f}%).")

    if reputation and reputation.status == SignalStatus.AVAILABLE and reputation.score is not None and reputation.score >= 50.0:
        reasons.insert(0, "An external threat-reputation feed explicitly flagged this URL as malicious.")

    if not reasons:
        reasons.append(f"No obvious phishing patterns were detected in '{host}', though this alone does not guarantee safety.")

    if adjustment_reason and adjustment_reason not in reasons:
        reasons.append(adjustment_reason)

    if verdict == "dangerous":
        summary = f"High risk detected: avoid opening '{host}' or entering any personal, banking, or login details."
        if rule_ids & {"URL_BRAND_IMPERSONATION", "URL_TYPOSQUAT_DOMAIN", "URL_EMBEDDED_DOMAIN_SPOOF"}:
            tips.append("Open the official app or type the real website address manually instead of clicking this link.")
        if rule_ids & {"URL_CREDENTIAL_KEYWORDS", "URL_PAYMENT_KEYWORDS"}:
            tips.append("Never share OTPs, passwords, PINs, CVVs, or KYC details through an unsolicited link.")
        tips.append("If you already entered details, change your password immediately and contact your bank/provider.")
    elif verdict == "suspicious":
        summary = f"Caution advised: '{host}' shows warning signs worth verifying before you click or sign in."
        if "URL_SHORTENER" in rule_ids:
            tips.append("Ask the sender what full link this shortened URL points to before opening it.")
        tips.append("Confirm the request independently using an official phone number, app, or website.")
        tips.append("Do not rush—scammers rely on urgency to stop you from double-checking.")
    else:
        summary = f"Low risk based on local URL inspection ({score:.0f}/100) for '{host}', with no major scam tricks detected."
        tips.append("Double-check the sender if you were not expecting this link.")
        tips.append("External live reputation checks may be offline, so always stay vigilant on unfamiliar sites.")

    return {
        "plain_english_summary": summary,
        "key_reasons": reasons,
        "safety_tips": tips,
    }


def not_implemented_signal() -> SignalResult:
    return SignalResult(SignalStatus.NOT_IMPLEMENTED)


def failed_signal(error: str) -> SignalResult:
    if not error:
        raise ValueError("A failure signal requires an error message")
    return SignalResult(SignalStatus.FAILED, error=error)


def _scored_signal(signal: SignalResult | None, weight: float) -> tuple[float | None, float, SignalStatus]:
    if signal is None:
        return None, weight, SignalStatus.UNAVAILABLE
    return (
        _clamp(signal.score) if signal.status == SignalStatus.AVAILABLE and signal.score is not None else None,
        weight,
        signal.status,
    )


def _clamp(value: float) -> float:
    return max(0.0, min(100.0, float(value)))


def _serialize(value: Any) -> Any:
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(key): _serialize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_serialize(item) for item in value]
    return value
