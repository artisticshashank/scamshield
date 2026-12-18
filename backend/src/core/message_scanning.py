"""Message URL extraction and independent multi-URL scanning."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Callable

from .ml_classifier import URLClassifier
from .risk_fusion import ScanResult, build_scan_result


@dataclass(frozen=True)
class ExtractionLimits:
    max_message_length: int = 100_000
    max_urls: int = 100
    max_url_length: int = 4_096


DEFAULT_LIMITS = ExtractionLimits()
_URL_PATTERN = re.compile(r"https?://[^\s<>'\"`]+", re.IGNORECASE)
_TRAILING_PUNCTUATION = ".,!?;:"
_CLOSING_PAIRS = {")": "(", "]": "[", "}": "{"}


class MessageScanError(ValueError):
    """Raised when message scanning input exceeds configured safety limits."""


def select_highest_result(results: list[ScanResult]) -> ScanResult:
    """Select the highest-risk result, breaking equal scores by severity."""

    severity = {"SAFE": 0, "SUSPICIOUS": 1, "DANGEROUS": 2}
    return max(
        results,
        key=lambda result: (result.risk_score, severity.get(result.verdict.upper(), -1)),
    )


def extract_urls(
    message: str,
    *,
    limits: ExtractionLimits = DEFAULT_LIMITS,
) -> list[str]:
    """Extract HTTP(S) URLs without normalization or network access."""

    if not isinstance(message, str):
        raise MessageScanError("Message must be a string")
    if len(message) > limits.max_message_length:
        raise MessageScanError("Message exceeds the maximum allowed length")
    if limits.max_urls < 1 or limits.max_url_length < 1:
        raise MessageScanError("Extraction limits must be positive")

    extracted: list[str] = []
    seen: set[str] = set()
    for match in _URL_PATTERN.finditer(message):
        candidate = _trim_url(match.group(0))
        if not candidate or len(candidate) > limits.max_url_length:
            continue
        if candidate not in seen:
            seen.add(candidate)
            extracted.append(candidate)
        if len(extracted) > limits.max_urls:
            raise MessageScanError("Message contains more URLs than allowed")
    return extracted


@dataclass(frozen=True)
class MessageScanResult:
    """Stable message-level contract over independently scanned URLs."""

    input_type: str
    original_message: str
    extracted_urls: list[str]
    scan_results: list[ScanResult]
    overall_verdict: str
    overall_risk_score: float | None
    recommendation: str
    metadata: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        result = asdict(self)
        result["scan_results"] = [scan.to_dict() for scan in self.scan_results]
        return result


def scan_url(
    url: str,
    *,
    classifier: URLClassifier | None = None,
    **scan_options: object,
) -> ScanResult:
    """Scan one URL through the same shared pipeline used by messages."""

    return build_scan_result(
        url,
        classifier=classifier,
        input_type="url",
        **scan_options,
    )


def analyze_message_cues(message: str) -> list[dict[str, object]]:
    """Flag common social-engineering text cues inside SMS/email bodies."""
    text = (message or "").lower()
    if not text.strip():
        return []
    cue_groups = (
        (
            "MSG_OTP_CREDENTIAL_REQUEST",
            "OTP / Password / PIN Request",
            "high",
            ("otp", "one-time code", "one time password", "password", "passcode", "cvv", "atm pin", "upi pin", "share your pin", "enter pin"),
            "Asks for a secret code, password, or PIN. Legitimate banks and companies never ask you to share these by message.",
        ),
        (
            "MSG_KYC_ACCOUNT_THREAT",
            "Account Block / KYC Threat",
            "high",
            ("kyc", "account will be blocked", "account blocked", "suspended", "deactivated", "frozen", "electricity will be cut", "power cut", "pan update", "aadhaar"),
            "Threatens to block your account or cut off a service unless you act—a classic scare tactic in SMS scams.",
        ),
        (
            "MSG_URGENCY_PRESSURE",
            "Urgency / Time Pressure",
            "medium",
            ("urgent", "immediately", "within 10 minutes", "within 24 hours", "act now", "final notice", "last chance", "expires today", "right now", "asap"),
            "Pressures you to act quickly so you do not stop to verify the sender.",
        ),
        (
            "MSG_PRIZE_REWARD_LURE",
            "Prize / Refund / Lottery Lure",
            "medium",
            ("won a", "lottery", "jackpot", "congratulations", "free gift", "cashback", "unclaimed refund", "tax refund", "claim your prize", "reward points"),
            "Promises unexpected money, prizes, or refunds—frequently used to lure clicks or fake payment approvals.",
        ),
        (
            "MSG_PARCEL_CUSTOMS_LURE",
            "Delivery / Customs Fee Lure",
            "medium",
            ("customs fee", "delivery failed", "parcel on hold", "package held", "reschedule delivery", "redelivery", "challan"),
            "Claims a parcel or traffic challan requires quick online payment. Verify directly on the official courier/government site.",
        ),
    )
    findings: list[dict[str, object]] = []
    for cue_id, title, severity, phrases, explanation in cue_groups:
        matched = [phrase for phrase in phrases if phrase in text]
        if matched:
            findings.append(
                {
                    "cue_id": cue_id,
                    "title": title,
                    "severity": severity,
                    "matched_phrases": matched[:4],
                    "explanation": explanation,
                }
            )
    return findings


def scan_message(
    message: str,
    *,
    classifier: URLClassifier | None = None,
    limits: ExtractionLimits = DEFAULT_LIMITS,
    scan_options: dict[str, object] | None = None,
) -> MessageScanResult:
    """Extract and scan each URL independently; never fetches any URL."""

    urls = extract_urls(message, limits=limits)
    cues = analyze_message_cues(message)
    options = scan_options or {}
    results = [
        build_scan_result(
            url,
            classifier=classifier,
            input_type="url",
            **options,
        )
        for url in urls
    ]
    if not results:
        rec = (
            "No HTTP/HTTPS URL was found, but this message contains social-engineering warning signs. Verify the sender independently before acting."
            if cues
            else "No HTTP or HTTPS URL was detected in this message."
        )
        return MessageScanResult(
            input_type="message",
            original_message=message,
            extracted_urls=[],
            scan_results=[],
            overall_verdict="no_url_detected",
            overall_risk_score=None,
            recommendation=rec,
            metadata={
                "aggregation_strategy": "maximum URL risk score",
                "url_count": 0,
                "limits": asdict(limits),
                "message_signals": cues,
            },
        )

    highest = select_highest_result(results)
    return MessageScanResult(
        input_type="message",
        original_message=message,
        extracted_urls=urls,
        scan_results=results,
        overall_verdict=highest.verdict,
        overall_risk_score=highest.risk_score,
        recommendation=highest.recommendation,
        metadata={
            "aggregation_strategy": "maximum URL risk score",
            "aggregation_strategy_validated": False,
            "url_count": len(urls),
            "limits": asdict(limits),
            "message_signals": cues,
        },
    )


def _trim_url(value: str) -> str:
    candidate = value
    while candidate and candidate[-1] in _TRAILING_PUNCTUATION:
        candidate = candidate[:-1]
    while candidate and candidate[-1] in _CLOSING_PAIRS:
        opener = _CLOSING_PAIRS[candidate[-1]]
        if candidate.count(candidate[-1]) > candidate.count(opener):
            candidate = candidate[:-1]
        else:
            break
    return candidate
