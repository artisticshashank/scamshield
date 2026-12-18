"""Modular, explainable security rules for normalized URLs."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Callable, Final

from .feature_extraction import URLFeatures, analyze_url_context
from .normalization import NormalizedURL


@dataclass(frozen=True)
class RuleThresholds:
    """Centralized thresholds and contribution weights for the rule layer."""

    excessive_url_length: int = 200
    excessive_percent_encoded_characters: int = 3
    reserved_invalid_tld_score: int = 100
    ip_host_score: int = 28
    userinfo_score: int = 34
    punycode_score: int = 24
    homoglyph_score: int = 0
    typosquat_score: int = 32
    embedded_domain_spoof_score: int = 30
    excessive_subdomains_score: int = 10
    suspicious_tld_score: int = 14
    suspicious_port_score: int = 6
    no_https_score: int = 4
    obfuscation_score: int = 12
    excessive_url_length_score: int = 5
    suspicious_keywords_score: int = 0
    credential_keywords_score: int = 10
    payment_keywords_score: int = 10
    urgency_keywords_score: int = 8
    url_shortener_score: int = 12
    double_slash_score: int = 8
    brand_impersonation_score: int = 28


DEFAULT_THRESHOLDS: Final = RuleThresholds()


@dataclass(frozen=True)
class RuleEvidence:
    """One explainable rule result, suitable for JSON serialization."""

    rule_id: str
    category: str
    severity: str
    triggered: bool
    score: int
    explanation: str
    feature: str
    value: object

    @property
    def contribution(self) -> int:
        """Alias used by consumers that call rule weights contributions."""

        return self.score

    def to_dict(self) -> dict[str, object]:
        result = asdict(self)
        result["contribution"] = self.contribution
        return result


Rule = Callable[[NormalizedURL, URLFeatures, RuleThresholds], RuleEvidence]


def _evidence(
    rule_id: str,
    category: str,
    severity: str,
    triggered: bool,
    score: int,
    explanation: str,
    feature: str,
    value: object,
) -> RuleEvidence:
    return RuleEvidence(
        rule_id=rule_id,
        category=category,
        severity=severity,
        triggered=triggered,
        score=score if triggered else 0,
        explanation=explanation,
        feature=feature,
        value=value,
    )


def rule_reserved_invalid_tld(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    triggered = bool(ctx["is_reserved_invalid"])
    return _evidence(
        "URL_RESERVED_INVALID_TLD", "domain", "critical", triggered, t.reserved_invalid_tld_score,
        f"The hostname '{url.hostname}' uses the reserved .invalid top-level domain, which cannot be a legitimate public website.",
        "hostname_tld", "invalid" if triggered else "",
    )


def rule_ip_host(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    scope = "a private/local network" if ctx["is_private_ip"] else "a raw numeric"
    return _evidence(
        "URL_IP_HOST", "host", "high", features.is_ip_host, t.ip_host_score,
        f"This link points to {scope} IP address ({url.hostname}) instead of a registered website name. Legitimate services rarely ask users to sign in via raw IP.",
        "is_ip_host", features.is_ip_host,
    )


def rule_userinfo(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    decoy = ctx["userinfo_decoy"]
    if decoy:
        explanation = (
            f"Deceptive '@' link: text before '@' ('{decoy}') looks like a trusted site, "
            f"but the browser actually connects to '{url.hostname}'."
        )
    else:
        explanation = f"The URL contains '@' user-info syntax that can hide the real destination ('{url.hostname}')."
    return _evidence(
        "URL_USERINFO_TRICK", "structure", "high", features.has_at_symbol, t.userinfo_score,
        explanation,
        "has_at_symbol", features.has_at_symbol,
    )


def rule_punycode(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    return _evidence(
        "URL_PUNYCODE", "domain", "high", features.is_punycode, t.punycode_score,
        f"The domain '{url.hostname}' uses punycode ('xn--') encoded international characters. Attackers often swap visually identical letters from other alphabets to imitate real brands.",
        "is_punycode", features.is_punycode,
    )


def rule_homoglyph(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    return _evidence(
        "URL_HOMOGLYPH_SIGNAL", "domain", "medium",
        features.has_homoglyph_similarity, t.homoglyph_score,
        f"The domain '{url.hostname}' shows a lookalike-character pattern overlapping with punycode encoding (informational; no extra score added).",
        "has_homoglyph_similarity", features.has_homoglyph_similarity,
    )


def rule_typosquat(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    match = ctx["matched_typosquat"]
    triggered = match is not None
    if isinstance(match, tuple):
        fake, target = match
        explanation = (
            f"Lookalike domain detected: '{fake}' in '{url.hostname}' mimics the official brand '{target}' "
            f"using digit/letter substitution."
        )
    else:
        explanation = "No typosquatting substitution was detected in the domain."
    return _evidence(
        "URL_TYPOSQUAT_DOMAIN", "brand", "high", triggered, t.typosquat_score,
        explanation,
        "typosquat_match", f"{match[0]}->{match[1]}" if isinstance(match, tuple) else "",
    )


def rule_embedded_domain_spoof(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    embedded = ctx["embedded_trusted_domain"]
    triggered = bool(embedded)
    explanation = (
        f"Subdomain spoofing: '{embedded}' appears inside '{url.hostname}', but the real website owner is the ending domain, not '{embedded}'."
        if embedded
        else "No trusted domain was embedded inside another hostname."
    )
    return _evidence(
        "URL_EMBEDDED_DOMAIN_SPOOF", "brand", "high", triggered, t.embedded_domain_spoof_score,
        explanation,
        "embedded_trusted_domain", str(embedded or ""),
    )


def rule_excessive_subdomains(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    return _evidence(
        "URL_EXCESSIVE_SUBDOMAINS", "domain", "medium",
        features.has_excessive_subdomains, t.excessive_subdomains_score,
        f"The hostname '{url.hostname}' stacks {features.subdomain_count} subdomain levels to push the real domain name further right where users often miss it.",
        "subdomain_count", features.subdomain_count,
    )


def rule_suspicious_tld(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    tld = ctx["matched_tld"]
    return _evidence(
        "URL_SUSPICIOUS_TLD", "domain", "medium", features.has_suspicious_tld,
        t.suspicious_tld_score,
        f"The domain uses the '.{tld}' ending, which is frequently used for disposable scam and phishing websites.",
        "has_suspicious_tld", tld or False,
    )


def rule_suspicious_port(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    return _evidence(
        "URL_SUSPICIOUS_PORT", "network", "medium", features.has_suspicious_port,
        t.suspicious_port_score,
        f"This link connects through an unusual network port (:{url.port}) instead of standard web ports (80/443).",
        "port", url.port,
    )


def rule_no_https(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    triggered = not features.is_https
    return _evidence(
        "URL_NO_HTTPS", "transport", "low", triggered, t.no_https_score,
        f"'{url.hostname}' uses unencrypted HTTP instead of HTTPS. Anyone on the network could read or tamper with data entered there (not proof of phishing by itself).",
        "is_https", features.is_https,
    )


def rule_obfuscation(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    triggered = (
        features.percent_encoded_character_count
        >= t.excessive_percent_encoded_characters
        or url.has_suspicious_encoding
    )
    return _evidence(
        "URL_OBFUSCATION", "structure", "medium", triggered, t.obfuscation_score,
        f"The link contains {features.percent_encoded_character_count} percent-encoded character(s) or disguised delimiters, which can hide where it leads.",
        "percent_encoded_character_count", features.percent_encoded_character_count,
    )


def rule_excessive_length(_: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    triggered = features.url_length > t.excessive_url_length
    return _evidence(
        "URL_EXCESSIVE_LENGTH", "structure", "low", triggered,
        t.excessive_url_length_score,
        f"The URL is unusually long ({features.url_length} characters), which can bury the real destination or suspicious parameters.",
        "url_length", features.url_length,
    )


def rule_suspicious_keywords(_: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    # Category-specific rules carry the score; this umbrella evidence is context only.
    triggered = (
        features.has_suspicious_keywords
        and not features.has_credential_keywords
        and not features.has_payment_keywords
        and not features.has_urgency_keywords
    )
    return _evidence(
        "URL_SUSPICIOUS_KEYWORDS", "content", "medium", triggered,
        t.suspicious_keywords_score,
        "The path or query contains a security-sensitive keyword pattern.",
        "has_suspicious_keywords", features.has_suspicious_keywords,
    )


def rule_credential_keywords(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    words = ctx["matched_credential_keywords"]
    # Official trusted domains legitimately have /login, /signin, /account pages.
    triggered = features.has_credential_keywords and not ctx["is_trusted_domain"]
    matched_text = ", ".join(f"'{w}'" for w in words[:5]) if isinstance(words, list) and words else "login/account wording"
    return _evidence(
        "URL_CREDENTIAL_KEYWORDS", "content", "medium",
        triggered, t.credential_keywords_score,
        f"Contains account/verification terms ({matched_text}) on an unrecognized host ('{url.hostname}'). Never enter passwords, OTPs, or KYC details unless you trust this exact domain.",
        "has_credential_keywords", ", ".join(words) if isinstance(words, list) else features.has_credential_keywords,
    )


def rule_payment_keywords(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    words = ctx["matched_payment_keywords"]
    triggered = features.has_payment_keywords and not ctx["is_trusted_domain"]
    matched_text = ", ".join(f"'{w}'" for w in words[:5]) if isinstance(words, list) and words else "payment wording"
    return _evidence(
        "URL_PAYMENT_KEYWORDS", "content", "medium",
        triggered, t.payment_keywords_score,
        f"Contains payment/reward terms ({matched_text}) on an unrecognized host ('{url.hostname}'). Verify invoices, refunds, or prize claims directly in the official app.",
        "has_payment_keywords", ", ".join(words) if isinstance(words, list) else features.has_payment_keywords,
    )


def rule_urgency_keywords(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    words = ctx["matched_urgency_keywords"]
    triggered = features.has_urgency_keywords and not ctx["is_trusted_domain"]
    matched_text = ", ".join(f"'{w}'" for w in words[:5]) if isinstance(words, list) and words else "urgent wording"
    return _evidence(
        "URL_URGENCY_KEYWORDS", "content", "medium",
        triggered, t.urgency_keywords_score,
        f"Uses pressure/urgency language ({matched_text}). Scammers create panic so people click before checking the real domain.",
        "has_urgency_keywords", ", ".join(words) if isinstance(words, list) else features.has_urgency_keywords,
    )


def rule_url_shortener(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    return _evidence(
        "URL_SHORTENER", "domain", "medium", features.is_url_shortener,
        t.url_shortener_score,
        f"'{url.hostname}' is a URL shortener that hides the true destination until clicked. Verify who sent it before opening.",
        "is_url_shortener", features.is_url_shortener,
    )


def rule_double_slash(_: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    return _evidence(
        "URL_DOUBLE_SLASH_PATH", "structure", "medium",
        features.has_double_slash_in_path, t.double_slash_score,
        "The URL path contains an extra '//' sequence, sometimes used to disguise open redirects or confuse readers.",
        "has_double_slash_in_path", features.has_double_slash_in_path,
    )


def rule_brand_impersonation(url: NormalizedURL, features: URLFeatures, t: RuleThresholds) -> RuleEvidence:
    ctx = analyze_url_context(url, features)
    brand = ctx["matched_brand"]
    # Don't double-score if already caught strictly by embedded trusted domain spoof with no separate brand token.
    triggered = bool(brand)
    explanation = (
        f"The well-known brand '{brand}' appears in '{url.hostname}{url.path}', which is NOT the official '{brand}' website. Attackers use brand names to earn instant trust."
        if brand
        else "A known brand appears in a non-official hostname or path."
    )
    return _evidence(
        "URL_BRAND_IMPERSONATION", "brand", "high",
        triggered, t.brand_impersonation_score,
        explanation,
        "possible_brand_impersonation", str(brand or features.possible_brand_impersonation),
    )


RULES: Final[tuple[Rule, ...]] = (
    rule_reserved_invalid_tld,
    rule_ip_host,
    rule_userinfo,
    rule_punycode,
    rule_homoglyph,
    rule_typosquat,
    rule_embedded_domain_spoof,
    rule_excessive_subdomains,
    rule_suspicious_tld,
    rule_suspicious_port,
    rule_no_https,
    rule_obfuscation,
    rule_excessive_length,
    rule_suspicious_keywords,
    rule_credential_keywords,
    rule_payment_keywords,
    rule_urgency_keywords,
    rule_url_shortener,
    rule_double_slash,
    rule_brand_impersonation,
)


def evaluate_rules(
    url: NormalizedURL,
    features: URLFeatures,
    thresholds: RuleThresholds = DEFAULT_THRESHOLDS,
) -> list[RuleEvidence]:
    """Evaluate all rules and return only triggered evidence in stable order."""

    return [
        evidence
        for rule in RULES
        if (evidence := rule(url, features, thresholds)).triggered
    ]
