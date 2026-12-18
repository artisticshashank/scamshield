"""Exact SHAP explanations for the fitted linear URL classifier.

For a binary logistic-regression model and an all-zero feature baseline,
the exact interventional SHAP value for feature i is coefficient_i * x_i.
The baseline is the model intercept. This preserves SHAP's additive
explanation without importing the heavyweight optional SHAP package.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import numpy as np

from .ml_classifier import MODEL_NAME, URLClassifier
from .normalization import NormalizedURL, normalize_url


@dataclass(frozen=True)
class SHAPFeature:
    """One character n-gram attribution from the exact linear SHAP calculation."""

    feature: str
    feature_value: float
    shap_value: float
    direction: str
    contribution: float
    explanation: str
    plain_language: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class SHAPResult:
    """Stable application contract for exact linear SHAP explanations."""

    explainer_type: str
    model_name: str
    model_version: str
    explained_class: str
    base_value: float
    prediction_value: float
    expected_value: float
    top_features: list[SHAPFeature]
    plain_language_summary: str
    metadata: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        result = asdict(self)
        result["top_features"] = [feature.to_dict() for feature in self.top_features]
        return result


def explain_url(
    model: URLClassifier,
    value: str | NormalizedURL,
    *,
    max_features: int = 10,
    top_positive: int | None = None,
    top_negative: int | None = None,
) -> SHAPResult:
    """Explain a URL using exact linear SHAP values in raw log-odds space.

    With the zero-vector background used by the previous LinearExplainer
    integration, each attribution is x_i * coefficient_i and the baseline
    is the intercept. Their sum exactly reconstructs decision_function.
    """

    if max_features < 1:
        raise ValueError("max_features must be positive")
    normalized = _normalize_input(value)
    matrix = model.vectorizer.transform([normalized.normalized_url])
    _validate_binary_classifier(model)

    coefficients = np.asarray(model.classifier.coef_[0], dtype=float)
    base_value = float(np.asarray(model.classifier.intercept_).reshape(-1)[0])
    nonzero_indices = matrix.indices
    nonzero_values = np.asarray(matrix.data, dtype=float)
    nonzero_shap = nonzero_values * coefficients[nonzero_indices]
    prediction_value = float(model.classifier.decision_function(matrix)[0])

    if not np.isclose(base_value + float(nonzero_shap.sum()), prediction_value, atol=1e-6):
        raise RuntimeError("Linear SHAP values do not reconcile with the classifier prediction")

    names = model.vectorizer.get_feature_names_out()
    positive_limit = top_positive if top_positive is not None else max_features
    negative_limit = top_negative if top_negative is not None else max_features
    ranked = _build_features(names[nonzero_indices], nonzero_values, nonzero_shap)
    selected = _select_features(ranked, positive_limit, negative_limit, max_features)
    return SHAPResult(
        explainer_type="exact_linear_shap_zero_baseline",
        model_name=MODEL_NAME,
        model_version=model.model_version,
        explained_class="phishing",
        base_value=base_value,
        prediction_value=prediction_value,
        expected_value=base_value,
        top_features=selected,
        plain_language_summary=_plain_language_summary(selected),
        metadata={
            "output_space": "log_odds",
            "shap_method": "exact linear SHAP with zero-vector background",
            "input": normalized.normalized_url,
            "feature_count": int(matrix.shape[1]),
            "nonzero_features": int(matrix.nnz),
            "shap_value_sum": float(nonzero_shap.sum()),
            "model_prediction": int(model.predict_one(normalized).predicted_class),
            "probability_is_calibrated": False,
            "baseline_note": "The zero-vector baseline represents an input with no active URL text features; the intercept is the baseline log-odds. SHAP values explain movement from this baseline, not a calibrated risk percentage.",
        },
    )


def _normalize_input(value: str | NormalizedURL) -> NormalizedURL:
    if isinstance(value, NormalizedURL):
        if not value.normalized_url:
            raise ValueError("URL input must not be empty")
        return value
    if isinstance(value, str):
        return normalize_url(value)
    raise ValueError("URL input must be a string or NormalizedURL")


def _validate_binary_classifier(model: URLClassifier) -> None:
    classes = {int(label) for label in model.classifier.classes_}
    if classes != {0, 1}:
        raise ValueError("SHAP explanations require a binary benign/phishing classifier")
    if np.asarray(model.classifier.coef_).shape[0] != 1:
        raise ValueError("SHAP explanations require a binary logistic-regression model")


def _build_features(
    names: np.ndarray,
    feature_values: np.ndarray,
    shap_values: np.ndarray,
) -> list[SHAPFeature]:
    result: list[SHAPFeature] = []
    for name, value, shap_value in zip(names, feature_values, shap_values):
        contribution = float(shap_value)
        if contribution == 0.0:
            continue
        direction = "phishing" if contribution > 0 else "benign"
        result.append(
            SHAPFeature(
                feature=str(name),
                feature_value=float(value),
                shap_value=contribution,
                direction=direction,
                contribution=contribution,
                explanation=(
                    f"Character n-gram {name!r} pushes the model toward "
                    f"{direction} by {contribution:+.6f} log-odds."
                ),
                plain_language=_plain_language(str(name), direction),
            )
        )
    return result




def _select_features(
    features: list[SHAPFeature],
    top_positive: int,
    top_negative: int,
    overall: int,
) -> list[SHAPFeature]:
    """Select important contributions from both directions within limits."""

    positives = sorted(
        (f for f in features if f.shap_value > 0),
        key=lambda f: f.shap_value,
        reverse=True,
    )[:top_positive]

    negatives = sorted(
        (f for f in features if f.shap_value < 0),
        key=lambda f: abs(f.shap_value),
        reverse=True,
    )[:top_negative]

    if overall <= 0:
        return []

    selected = []

    # Reserve one slot for each direction when possible.
    if overall >= 2 and positives and negatives:
        selected.extend([positives[0], negatives[0]])

    # Fill remaining slots using the strongest remaining contributions.
    remaining = [
        f for f in positives + negatives
        if f not in selected
    ]

    remaining.sort(
        key=lambda f: abs(f.shap_value),
        reverse=True,
    )

    selected.extend(remaining[:overall - len(selected)])

    return sorted(
        selected,
        key=lambda f: abs(f.shap_value),
        reverse=True,
    )



def _plain_language(feature: str, direction: str) -> str:
    """Translate model text fragments without presenting them as proof."""
    token = feature.lower().strip()
    patterns = (
        (("login", "signin", "sign-in", "log-in", "logi", "sign"), "login wording"),
        (("verify", "verif", "confirm", "validat"), "verification or confirmation wording"),
        (("password", "passwd", "pass", "credent", "otp", "kyc", "pin", "cvv", "aadhaar"), "sensitive credential / KYC / OTP wording"),
        (("payment", "billing", "invoice", "wallet", "pay", "refund", "upi", "card"), "payment or billing wording"),
        (("account", "accou", "profile", "member"), "account-related wording"),
        (("secure", "secur", "auth", "protect"), "security or authentication wording"),
        (("bank", "hdfc", "icici", "sbi", "chase", "paypal", "paypa"), "banking or payment-brand wording"),
        (("amazon", "apple", "google", "micros", "netfl"), "major brand-name wording"),
        (("urgent", "urgen", "alert", "suspen", "block", "lock", "expir", "claim", "prize", "reward", "free"), "urgency or reward-lure wording"),
        ((".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".loan", ".icu", ".shop", ".club", ".info"), "a high-risk / disposable domain ending"),
        ((".gov", ".edu", ".org", ".ac."), "a public-institution domain ending"),
        (("http:", "http/"), "an unencrypted HTTP prefix"),
        (("https",), "an encrypted HTTPS prefix"),
        (("www.",), "a standard 'www.' web prefix"),
        ((".com", ".net", ".co.in"), "a common web-address ending"),
        (("@",), "the deceptive '@' separator"),
        (("xn--",), "punycode lookalike encoding"),
        (("-",), "a hyphenated domain pattern"),
    )
    matched = next((label for needles, label in patterns if any(n in token for n in needles)), None)
    if direction == "phishing":
        if matched:
            return f"Fragment '{feature}' looks like {matched}, which nudged the ML model toward phishing-like risk. (Context matters—legitimate sites can share words.)"
        return f"Fragment '{feature}' statistically appeared more often in phishing URLs in training data and nudged the ML model upward."
    if matched:
        return f"Fragment '{feature}' looks like {matched}, which nudged the ML model toward benign-like sites. (Not a guarantee of safety on its own.)"
    return f"Fragment '{feature}' statistically appeared more often in legitimate URLs in training data and nudged the ML model downward."


def _plain_language_summary(features: list[SHAPFeature]) -> str:
    positive = [item for item in features if item.shap_value > 0]
    negative = [item for item in features if item.shap_value < 0]
    if not features:
        return "The model produced no non-zero text-fragment explanations for this URL."
    parts = []
    if positive:
        top_pos = ", ".join(f"'{item.feature}'" for item in positive[:3])
        parts.append(f"{len(positive)} pattern(s) pushed risk up (top: {top_pos})")
    if negative:
        top_neg = ", ".join(f"'{item.feature}'" for item in negative[:3])
        parts.append(f"{len(negative)} pushed risk down (top: {top_neg})")
    return "; ".join(parts) + ". These explain how the ML text model leaned—rules and destination checks determine the full verdict."
