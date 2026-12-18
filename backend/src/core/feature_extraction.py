"""Deterministic URL features shared by rules and the ML baseline."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from ipaddress import ip_address
import math
import re
from urllib.parse import parse_qsl, urlsplit

from .normalization import NormalizedURL


@dataclass(frozen=True)
class URLFeatures:
    """Numeric and boolean feature schema for one normalized URL."""

    url_length: int
    hostname_length: int
    path_length: int
    query_length: int
    dot_count: int
    hyphen_count: int
    underscore_count: int
    digit_count: int
    special_character_count: int
    subdomain_count: int
    path_depth: int
    query_parameter_count: int
    fragment_length: int
    percent_encoded_character_count: int
    entropy: float
    digit_ratio: float
    special_character_ratio: float
    is_https: bool
    is_ip_host: bool
    has_at_symbol: bool
    has_double_slash_in_path: bool
    is_punycode: bool
    has_suspicious_tld: bool
    has_excessive_subdomains: bool
    has_suspicious_port: bool
    is_url_shortener: bool
    has_suspicious_keywords: bool
    has_credential_keywords: bool
    has_payment_keywords: bool
    has_urgency_keywords: bool
    has_brand_name: bool
    possible_brand_impersonation: bool
    has_homoglyph_similarity: bool

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable feature mapping."""

        return asdict(self)


_SUSPICIOUS_TLDS = frozenset(
    {
        "buzz",
        "cam",
        "cf",
        "cfd",
        "click",
        "club",
        "download",
        "fit",
        "ga",
        "gdn",
        "gq",
        "icu",
        "info",
        "live",
        "loan",
        "ml",
        "pw",
        "rest",
        "sbs",
        "shop",
        "tk",
        "top",
        "vip",
        "work",
        "xyz",
        "zip",
    }
)
_URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "cutt.ly",
        "is.gd",
        "ow.ly",
        "rb.gy",
        "rebrand.ly",
        "shorturl.at",
        "t.co",
        "tiny.cc",
        "tinyurl.com",
    }
)
_CREDENTIAL_KEYWORDS = frozenset(
    {
        "aadhaar",
        "account",
        "auth",
        "authenticate",
        "credential",
        "cvv",
        "kyc",
        "login",
        "otp",
        "pan",
        "passcode",
        "password",
        "pin",
        "signin",
        "unlock",
        "verify",
    }
)
_PAYMENT_KEYWORDS = frozenset(
    {
        "billing",
        "card",
        "cashback",
        "challan",
        "checkout",
        "invoice",
        "lottery",
        "pay",
        "payment",
        "prize",
        "refund",
        "reward",
        "upi",
        "wallet",
    }
)
_URGENCY_KEYWORDS = frozenset(
    {
        "alert",
        "blocked",
        "claim",
        "deadline",
        "expire",
        "giveaway",
        "immediately",
        "locked",
        "now",
        "suspended",
        "unusual",
        "urgent",
        "warning",
        "winner",
        "within",
    }
)
_BRAND_DOMAINS = {
    "apple": frozenset({"apple.com", "icloud.com"}),
    "amazon": frozenset({"amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"}),
    "google": frozenset({"google.com", "google.co.in", "googleapis.com", "youtube.com"}),
    "microsoft": frozenset({"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"}),
    "paypal": frozenset({"paypal.com"}),
    "netflix": frozenset({"netflix.com"}),
    "facebook": frozenset({"facebook.com", "fb.com"}),
    "instagram": frozenset({"instagram.com"}),
    "whatsapp": frozenset({"whatsapp.com", "whatsapp.net"}),
    "meta": frozenset({"meta.com", "facebook.com", "instagram.com", "whatsapp.com"}),
    "chase": frozenset({"chase.com"}),
    "linkedin": frozenset({"linkedin.com"}),
    "github": frozenset({"github.com", "github.io"}),
    "dropbox": frozenset({"dropbox.com"}),
    "adobe": frozenset({"adobe.com"}),
    "sbi": frozenset({"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"}),
    "hdfcbank": frozenset({"hdfcbank.com"}),
    "icicibank": frozenset({"icicibank.com"}),
    "axisbank": frozenset({"axisbank.com"}),
    "kotak": frozenset({"kotak.com", "kotakbank.com"}),
    "paytm": frozenset({"paytm.com"}),
    "phonepe": frozenset({"phonepe.com"}),
    "irctc": frozenset({"irctc.co.in"}),
    "indiapost": frozenset({"indiapost.gov.in"}),
}
_TRUSTED_DOMAINS = frozenset(
    {
        "adobe.com",
        "amazon.co.uk",
        "amazon.com",
        "amazon.in",
        "apple.com",
        "axisbank.com",
        "chatgpt.com",
        "chase.com",
        "cloudflare.com",
        "dropbox.com",
        "facebook.com",
        "flipkart.com",
        "github.com",
        "google.co.in",
        "google.com",
        "hdfcbank.com",
        "icicibank.com",
        "icloud.com",
        "india.gov.in",
        "indiapost.gov.in",
        "instagram.com",
        "irctc.co.in",
        "kotak.com",
        "linkedin.com",
        "live.com",
        "meta.com",
        "microsoft.com",
        "microsoftonline.com",
        "mozilla.org",
        "myntra.com",
        "netflix.com",
        "npmjs.com",
        "office.com",
        "onlinesbi.sbi",
        "openai.com",
        "outlook.com",
        "paypal.com",
        "paytm.com",
        "phonepe.com",
        "python.org",
        "sbi.co.in",
        "stackoverflow.com",
        "whatsapp.com",
        "wikipedia.org",
        "youtube.com",
    }
)
# Distinctive brands safe for substring matching inside concatenated/hyphenated hostnames.
_SHORT_TOKEN_ONLY_BRANDS = frozenset({"meta", "sbi", "chase", "apple"})
_TYPOSQUAT_TARGETS = (
    "paypal",
    "amazon",
    "google",
    "microsoft",
    "apple",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "linkedin",
    "github",
    "hdfcbank",
    "icicibank",
    "axisbank",
    "paytm",
    "phonepe",
    "chase",
    "sbi",
)
_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)
_TOKEN_PATTERN = re.compile(r"[a-z0-9]+")


def _matches_domain(hostname: str, domain: str) -> bool:
    return hostname == domain or hostname.endswith(f".{domain}")


def _is_official_brand_host(hostname: str, official_domains: frozenset[str]) -> bool:
    return any(_matches_domain(hostname, domain) for domain in official_domains)


def find_trusted_domain(url: NormalizedURL) -> str | None:
    """Return the matching trusted official domain only when URL structure is clean."""
    if (
        url.scheme != "https"
        or url.is_ip_host
        or url.is_punycode
        or "@" in url.original_url
        or "//" in url.path
        or (url.port is not None and url.port not in {80, 443})
        or url.has_suspicious_encoding
    ):
        return None
    for domain in _TRUSTED_DOMAINS:
        if _matches_domain(url.hostname, domain):
            return domain
    return None


def find_embedded_trusted_domain(hostname: str) -> str | None:
    """Detect trusted domains embedded as deceptive subdomains/labels of another host."""
    for domain in _TRUSTED_DOMAINS:
        if _matches_domain(hostname, domain):
            continue
        if f"{domain}." in hostname or f".{domain}." in f".{hostname}":
            return domain
    return None


def find_typosquat(hostname: str) -> tuple[str, str] | None:
    """Detect digit/leetspeak/rn lookalike substitutions for major brands."""
    # Ignore any official domain.
    for official in _BRAND_DOMAINS.values():
        if _is_official_brand_host(hostname, official):
            return None

    labels = [label for label in hostname.split(".") if label]
    # Check all labels except the TLD.
    host_labels = labels[:-1] if len(labels) > 1 else labels
    tokens: list[str] = []
    for label in host_labels:
        tokens.extend(_TOKEN_PATTERN.findall(label))
    for token in tokens:
        if len(token) < 3:
            continue
        normalized_leet = token.translate(_LEET_MAP).replace("rn", "m").replace("vv", "w")
        # Also test '1' -> 'i' variant (e.g. netf1ix, gma1l, 1nstagram).
        normalized_i = token.translate(str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"}))
        for target in _TYPOSQUAT_TARGETS:
            official = _BRAND_DOMAINS.get(target, frozenset())
            if _is_official_brand_host(hostname, official):
                continue
            if token == target:
                continue
            if normalized_leet == target or normalized_i == target:
                return (token, target)
            # Detect single-character deletion/swap only for longer brands (>= 6 chars).
            if len(target) >= 6 and len(token) == len(target):
                diffs = sum(a != b for a, b in zip(token, target))
                if diffs == 1 and sorted(token) == sorted(target):
                    return (token, target)
    return None


def _extract_userinfo_decoy(original_url: str) -> str | None:
    candidate = original_url.strip()
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", candidate):
        candidate = f"https://{candidate}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None
    if parsed.username:
        return parsed.username
    return None


def _is_private_or_special_ip(hostname: str) -> bool:
    try:
        addr = ip_address(hostname)
    except ValueError:
        return False
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved)


def _match_brand_impersonation(url: NormalizedURL) -> str | None:
    host_tokens = set(_TOKEN_PATTERN.findall(url.hostname.lower()))
    path_tokens = set(_TOKEN_PATTERN.findall(url.path.lower()))
    host_only = url.hostname.lower()
    path_only = url.path.lower()
    for brand, official_domains in _BRAND_DOMAINS.items():
        if _is_official_brand_host(host_only, official_domains):
            continue
        if brand in _SHORT_TOKEN_ONLY_BRANDS:
            # Require token boundary for short brands to avoid false positives like 'purchase' or 'metadata'.
            if brand in host_tokens or (brand == "apple" and "apple" in path_tokens):
                return brand
        else:
            if brand in host_only or brand in path_tokens:
                return brand
    # Also catch hyphenated/dot-separated short brand in host (e.g. apple-support.xyz, sbi-kyc.top).
    for brand in _SHORT_TOKEN_ONLY_BRANDS:
        if _is_official_brand_host(host_only, _BRAND_DOMAINS[brand]):
            continue
        if brand in host_tokens:
            return brand
    _ = path_only
    return None


def analyze_url_context(url: NormalizedURL, features: URLFeatures) -> dict[str, object]:
    """Return exact matched tokens and trust context for human-readable explanations."""
    searchable = " ".join((url.hostname, url.path, url.query, url.fragment)).lower()
    tokens = set(_TOKEN_PATTERN.findall(searchable))
    tld = url.hostname.rsplit(".", maxsplit=1)[-1] if "." in url.hostname else ""
    trusted = find_trusted_domain(url)
    embedded = find_embedded_trusted_domain(url.hostname)
    typosquat = find_typosquat(url.hostname)
    matched_brand = _match_brand_impersonation(url)
    return {
        "is_trusted_domain": trusted is not None,
        "trusted_domain": trusted,
        "matched_tld": tld if tld in _SUSPICIOUS_TLDS else None,
        "matched_brand": matched_brand,
        "embedded_trusted_domain": embedded,
        "matched_typosquat": typosquat,
        "matched_credential_keywords": sorted(tokens & _CREDENTIAL_KEYWORDS),
        "matched_payment_keywords": sorted(tokens & _PAYMENT_KEYWORDS),
        "matched_urgency_keywords": sorted(tokens & _URGENCY_KEYWORDS),
        "is_reserved_invalid": url.hostname == "invalid" or url.hostname.endswith(".invalid"),
        "is_private_ip": _is_private_or_special_ip(url.hostname),
        "userinfo_decoy": _extract_userinfo_decoy(url.original_url),
    }


def extract_features(url: NormalizedURL) -> URLFeatures:
    """Extract the complete Phase 1 feature schema without network access."""

    searchable = " ".join((url.hostname, url.path, url.query, url.fragment)).lower()
    tokens = set(_TOKEN_PATTERN.findall(searchable))
    host_tokens = set(_TOKEN_PATTERN.findall(url.hostname.lower()))
    tld = url.hostname.rsplit(".", maxsplit=1)[-1] if "." in url.hostname else ""
    labels = url.hostname.split(".")
    subdomain_count = max(0, len(labels) - 2) if not url.is_ip_host else 0
    matched_brand = _match_brand_impersonation(url)
    brands = {
        brand
        for brand, official_domains in _BRAND_DOMAINS.items()
        if brand in host_tokens
        or (brand not in _SHORT_TOKEN_ONLY_BRANDS and brand in tokens)
        or _is_official_brand_host(url.hostname, official_domains)
    }
    has_brand_name = bool(brands) or matched_brand is not None
    possible_brand_impersonation = matched_brand is not None or find_embedded_trusted_domain(url.hostname) is not None
    special_character_count = sum(
        not character.isalnum() for character in url.normalized_url
    )
    total_length = len(url.normalized_url)

    return URLFeatures(
        url_length=total_length,
        hostname_length=len(url.hostname),
        path_length=len(url.path),
        query_length=len(url.query),
        dot_count=url.hostname.count("."),
        hyphen_count=url.normalized_url.count("-"),
        underscore_count=url.normalized_url.count("_"),
        digit_count=sum(character.isdigit() for character in url.normalized_url),
        special_character_count=special_character_count,
        subdomain_count=subdomain_count,
        path_depth=len([part for part in url.path.split("/") if part]),
        query_parameter_count=len(parse_qsl(url.query, keep_blank_values=True)),
        fragment_length=len(url.fragment),
        percent_encoded_character_count=len(
            re.findall(r"%[0-9A-Fa-f]{2}", url.original_url)
        ),
        entropy=_shannon_entropy(url.normalized_url),
        digit_ratio=_ratio(
            sum(character.isdigit() for character in url.normalized_url), total_length
        ),
        special_character_ratio=_ratio(special_character_count, total_length),
        is_https=url.scheme == "https",
        is_ip_host=url.is_ip_host,
        has_at_symbol="@" in url.original_url,
        has_double_slash_in_path="//" in url.path,
        is_punycode=url.is_punycode,
        has_suspicious_tld=tld in _SUSPICIOUS_TLDS,
        has_excessive_subdomains=subdomain_count >= 4,
        has_suspicious_port=url.port is not None
        and url.port not in {80, 443},
        is_url_shortener=url.hostname in _URL_SHORTENERS,
        has_suspicious_keywords=bool(
            tokens & (_CREDENTIAL_KEYWORDS | _PAYMENT_KEYWORDS | _URGENCY_KEYWORDS)
        ),
        has_credential_keywords=bool(tokens & _CREDENTIAL_KEYWORDS),
        has_payment_keywords=bool(tokens & _PAYMENT_KEYWORDS),
        has_urgency_keywords=bool(tokens & _URGENCY_KEYWORDS),
        has_brand_name=has_brand_name,
        possible_brand_impersonation=possible_brand_impersonation,
        has_homoglyph_similarity=url.is_punycode,
    )


def _ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
