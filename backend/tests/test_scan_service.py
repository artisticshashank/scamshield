import json
from dataclasses import dataclass
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from api import app as api_module
from core.message_scanning import ExtractionLimits
from core.ml_classifier import URLClassifier, URLRecord
from core.redirect_analysis import RedirectResponse
from core.reputation import ReputationResult, ReputationStatus
from core.risk_fusion import SignalStatus
from core.scan_service import MLClassifierService, ScanInputError, ScanService, ServiceLimits


class FakeRedirect:
    def resolve(self, url: str):
        class Result:
            status = "completed"
            risk_score = 12.0

            def to_dict(self):
                return {
                    "status": self.status,
                    "original_url": url,
                    "final_url": url,
                    "risk_score": self.risk_score,
                    "chain": [],
                }

        return Result()


@dataclass
class FakeDomain:
    risk_score: float = 8.0
    status: str = "available"

    def to_dict(self):
        return {"status": self.status, "hostname": "example.com", "risk_score": self.risk_score}


class FakeProvider:
    name = "fake"

    def check(self, url: str):
        return ReputationResult(
            provider=self.name,
            status=ReputationStatus.AVAILABLE,
            queried_url=url,
            is_malicious=False,
        )


def make_service(**kwargs) -> ScanService:
    return ScanService(
        classifier_service=MLClassifierService(),
        domain_collector=lambda _: FakeDomain(),
        redirect_resolver=FakeRedirect(),
        **kwargs,
    )


def test_url_scan_uses_shared_pipeline_and_explicit_unavailable_components() -> None:
    result = make_service().scan("https://example.com/login", "url")
    serialized = result.to_dict()

    json.dumps(serialized)
    assert result.input_type == "url"
    assert result.ml_result.status == SignalStatus.UNAVAILABLE
    assert result.shap_result.status == SignalStatus.UNAVAILABLE
    assert result.reputation_result.status == SignalStatus.UNAVAILABLE
    assert result.domain_intelligence_result.status == SignalStatus.AVAILABLE
    assert result.redirect_result.status == SignalStatus.AVAILABLE


def test_configured_reputation_is_included_without_exposing_provider_objects() -> None:
    result = make_service(reputation_providers=[FakeProvider()]).scan(
        "https://example.com", "url"
    )

    assert result.reputation_result.status == SignalStatus.AVAILABLE
    assert result.reputation_result.score == 0
    assert "fake" in result.reputation_result.value["provider_results"][0]["provider"]


def test_message_scans_each_url_deduplicated_and_uses_maximum_risk() -> None:
    result = make_service().scan(
        "Visit https://example.com/a, https://example.com/b and https://example.com/a.",
        "message",
    )

    assert result.extracted_urls == ["https://example.com/a", "https://example.com/b"]
    assert len(result.scan_results) == 2
    assert result.overall_risk_score == max(scan.risk_score for scan in result.scan_results)


def test_message_without_urls_is_not_safe() -> None:
    result = make_service().scan("Your account is locked.", "message")

    assert result.overall_verdict == "NO_URL"
    assert result.overall_risk_score is None


def test_auto_selects_url_or_message() -> None:
    service = make_service()
    assert service.scan("https://example.com", "auto").input_type == "url"
    assert service.scan("See https://example.com", "auto").input_type == "message"


@pytest.mark.parametrize(
    "value",
    ["", "   "],
)
def test_invalid_input_is_rejected(value: str) -> None:
    with pytest.raises(ScanInputError):
        make_service().scan(value)


def test_limits_and_input_type_are_enforced() -> None:
    service = make_service(
        limits=ServiceLimits(
            max_input_length=10,
            extraction=ExtractionLimits(max_message_length=10),
        )
    )
    with pytest.raises(ScanInputError):
        service.scan("https://example.com")
    with pytest.raises(ScanInputError):
        make_service().scan("https://example.com", "invalid")


def test_api_scan_health_validation_and_no_network_controls() -> None:
    original = api_module.service
    api_module.service = make_service()
    try:
        client = TestClient(api_module.app)
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["components"]["ml"] == "unavailable"

        response = client.post("/scan", json={"input": "https://example.com", "input_type": "url"})
        assert response.status_code == 200
        assert response.json()["input_type"] == "url"

        message = client.post(
            "/scan",
            json={"input": "Visit https://example.com/login", "input_type": "message"},
        )
        assert message.status_code == 200
        assert message.json()["overall_verdict"] != "NO_URL"

        assert client.post("/scan", json={"input": ""}).status_code == 422
        assert client.post("/scan", json={"input": "https://example.com", "input_type": "bad"}).status_code == 422
        assert client.post(
            "/scan",
            json={"input": "https://example.com", "request_id": "not-a-uuid"},
        ).status_code == 422
        assert client.post(
            "/scan",
            json={"input": "https://example.com", "proxy": "http://internal"},
        ).status_code == 200
        assert "proxy" not in client.post(
            "/scan", json={"input": "https://example.com"}
        ).json()
        assert client.post("/scan", content="{not-json").status_code == 422
    finally:
        api_module.service = original


def test_api_rejects_oversized_input() -> None:
    original = api_module.service
    api_module.service = make_service(
        limits=ServiceLimits(max_input_length=5)
    )
    try:
        response = TestClient(api_module.app).post(
            "/scan", json={"input": "https://example.com"}
        )
        assert response.status_code == 422
    finally:
        api_module.service = original


def test_api_scan_cors_preflight_is_allowed() -> None:
    response = TestClient(api_module.app).options(
        "/scan",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:3000"
    assert "POST" in response.headers["access-control-allow-methods"]
    assert "content-type" in response.headers["access-control-allow-headers"].lower()


def test_api_scan_cors_allows_only_this_projects_vercel_previews() -> None:
    allowed_origin = "https://scamshield-preview-123abc-shashank-hus-projects.vercel.app"
    allowed = TestClient(api_module.app).options(
        "/scan",
        headers={
            "Origin": allowed_origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == allowed_origin

    disallowed_origin = "https://scamshield-preview-123abc-attacker.vercel.app"
    disallowed = TestClient(api_module.app).options(
        "/scan",
        headers={
            "Origin": disallowed_origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert "access-control-allow-origin" not in disallowed.headers


def test_guest_cookie_secure_flag_is_environment_aware(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCAMSHIELD_COOKIE_SECURE", raising=False)
    monkeypatch.setenv("SCAMSHIELD_ENV", "development")
    assert api_module.guest_cookie_secure() is False
    monkeypatch.setenv("SCAMSHIELD_ENV", "production")
    assert api_module.guest_cookie_secure() is True


def test_authenticated_request_id_reuse_with_different_payload_returns_409(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_service = api_module.service
    original_store = api_module.store
    original_verify = api_module.verify_bearer
    api_module.service = make_service()
    api_module.store = api_module.ProductStore()
    api_module.verify_bearer = lambda _: "00000000-0000-0000-0000-000000000001"
    try:
        client = TestClient(api_module.app)
        first = client.post(
            "/scan",
            headers={"Authorization": "Bearer valid"},
            json={"input": "https://first.example", "input_type": "url", "request_id": "00000000-0000-0000-0000-000000000010"},
        )
        assert first.status_code == 200
        retry = client.post(
            "/scan",
            headers={"Authorization": "Bearer valid"},
            json={"input": "https://first.example", "input_type": "url", "request_id": "00000000-0000-0000-0000-000000000010"},
        )
        assert retry.status_code == 200
        assert retry.json() == first.json()
        conflict = client.post(
            "/scan",
            headers={"Authorization": "Bearer valid"},
            json={"input": "https://second.example", "input_type": "url", "request_id": "00000000-0000-0000-0000-000000000010"},
        )
        assert conflict.status_code == 409
    finally:
        api_module.service = original_service
        api_module.store = original_store
        api_module.verify_bearer = original_verify



def test_shap_is_attached_to_scan_and_does_not_change_risk_score(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [
        URLRecord("https://docs.example.org/home", 0),
        URLRecord("https://public.example.net/about", 0),
        URLRecord("https://reference.example.com/guide", 0),
        URLRecord("http://urgent-login.invalid/account/verify", 1),
        URLRecord("http://payment-alert.invalid/card/confirm", 1),
        URLRecord("http://secure-bank.invalid/password/reset", 1),
    ]
    service = make_service()
    service.classifier_service.classifier = URLClassifier.fit(records)
    explanation = SimpleNamespace(
        to_dict=lambda: {
            "explainer_type": "shap.LinearExplainer",
            "plain_language_summary": "A URL text pattern influenced the model.",
            "top_features": [],
        }
    )
    monkeypatch.setattr("core.scan_service.explain_url", lambda *args, **kwargs: explanation)

    explained = service.scan("https://docs.example.org/home", "url")
    assert explained.shap_result.status == SignalStatus.AVAILABLE
    assert explained.shap_result.value["explainer_type"] == "shap.LinearExplainer"

    monkeypatch.setattr(
        "core.scan_service.explain_url",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("SHAP unavailable")),
    )
    without_explanation = service.scan("https://docs.example.org/home", "url")
    assert without_explanation.shap_result.status == SignalStatus.FAILED
    assert without_explanation.risk_score == pytest.approx(explained.risk_score)



def test_authenticated_history_can_fetch_a_saved_report_for_its_owner() -> None:
    original_store = api_module.store
    original_verify = api_module.verify_bearer
    api_module.store = api_module.ProductStore()
    api_module.verify_bearer = lambda authorization: (
        "00000000-0000-0000-0000-000000000001"
        if authorization == "Bearer owner"
        else "00000000-0000-0000-0000-000000000002"
    )
    try:
        client = TestClient(api_module.app)
        scanned = client.post(
            "/scan",
            headers={"Authorization": "Bearer owner"},
            json={
                "input": "https://safe.example.com/help",
                "input_type": "url",
                "request_id": "00000000-0000-0000-0000-000000000010",
            },
        )
        assert scanned.status_code == 200
        scan_id = scanned.json()["scan_id"]

        listed = client.get("/history", headers={"Authorization": "Bearer owner"})
        assert listed.status_code == 200
        assert listed.json()["items"][0]["id"] == scan_id

        fetched = client.get(
            f"/history/{scan_id}",
            headers={"Authorization": "Bearer owner"},
        )
        assert fetched.status_code == 200
        assert fetched.json()["response"] == scanned.json()

        denied = client.get(
            f"/history/{scan_id}",
            headers={"Authorization": "Bearer other-user"},
        )
        assert denied.status_code == 404
    finally:
        api_module.store = original_store
        api_module.verify_bearer = original_verify



def test_overall_scan_deadline_marks_slow_external_intelligence_failed() -> None:
    import time

    def slow_domain(_: object) -> FakeDomain:
        time.sleep(0.2)
        return FakeDomain()

    service = ScanService(
        classifier_service=MLClassifierService(),
        domain_collector=slow_domain,
        redirect_resolver=FakeRedirect(),
        limits=ServiceLimits(overall_timeout_seconds=0.05),
    )

    result = service.scan("https://example.com/help", "url")

    assert result.domain_intelligence_result.status == SignalStatus.FAILED
    assert result.domain_intelligence_result.error == "Overall scan time budget exceeded"
    assert result.redirect_result.status == SignalStatus.AVAILABLE


def test_scan_limits_reject_non_positive_overall_timeout() -> None:
    with pytest.raises(ValueError):
        ServiceLimits(overall_timeout_seconds=0)


def test_google_safe_browsing_provider_is_opt_in_and_wired_from_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SCAMSHIELD_GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    assert api_module.configured_reputation_providers() == ()

    monkeypatch.setenv("SCAMSHIELD_GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    providers = api_module.configured_reputation_providers()

    assert len(providers) == 1
    assert providers[0].name == "google_safe_browsing"
    assert providers[0].api_key == "test-key"
    assert providers[0].cache is not None



def test_slow_scan_does_not_block_health_or_other_api_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    entered_scan = Event()
    release_scan = Event()
    original_service = api_module.service
    original_store = api_module.store
    original_verify = api_module.verify_bearer
    service = make_service()
    original_scan = service.scan

    def slow_scan(value: str, input_type: str = "auto"):
        entered_scan.set()
        if not release_scan.wait(timeout=2):
            raise TimeoutError("test scan was not released")
        return original_scan(value, input_type)

    service.scan = slow_scan
    api_module.service = service
    api_module.store = api_module.ProductStore()
    api_module.verify_bearer = lambda _: None
    try:
        client = TestClient(api_module.app)
        with ThreadPoolExecutor(max_workers=2) as executor:
            scan_future = executor.submit(
                client.post,
                "/scan",
                json={"input": "https://example.com", "input_type": "url"},
            )
            assert entered_scan.wait(timeout=1)
            health_future = executor.submit(client.get, "/health")
            try:
                health = health_future.result(timeout=0.5)
                assert health.status_code == 200
            finally:
                release_scan.set()
            assert scan_future.result(timeout=2).status_code == 200
    finally:
        release_scan.set()
        api_module.service = original_service
        api_module.store = original_store
        api_module.verify_bearer = original_verify



def test_bundled_model_runs_live_ml_and_shap_without_external_network() -> None:
    service = api_module.service
    original_domain_collector = service.domain_collector
    original_redirect_resolver = service.redirect_resolver
    service.domain_collector = lambda _: FakeDomain()
    service.redirect_resolver = FakeRedirect()
    try:
        assert service.classifier_service.status == SignalStatus.AVAILABLE
        result = service.scan(
            "http://parcel-customs-release.invalid/pay/urgent-fee",
            "url",
        )

        assert result.verdict == "dangerous"
        assert result.risk_score == 100.0
        assert result.ml_result.status == SignalStatus.AVAILABLE
        assert result.shap_result.status == SignalStatus.AVAILABLE
        assert result.shap_result.value["explainer_type"] == "exact_linear_shap_zero_baseline"
    finally:
        service.domain_collector = original_domain_collector
        service.redirect_resolver = original_redirect_resolver



def test_history_api_returns_503_when_persistence_is_unavailable() -> None:
    original_store = api_module.store
    original_verify = api_module.verify_bearer

    class UnavailableStore:
        def history(self, user_id: str):
            from product_layer import ProductStoreError
            raise ProductStoreError("database offline")

    api_module.store = UnavailableStore()
    api_module.verify_bearer = lambda _: "00000000-0000-0000-0000-000000000001"
    try:
        response = TestClient(api_module.app).get(
            "/history",
            headers={"Authorization": "Bearer owner"},
        )
        assert response.status_code == 503
        assert response.json()["detail"] == "Scan history is unavailable"
    finally:
        api_module.store = original_store
        api_module.verify_bearer = original_verify
