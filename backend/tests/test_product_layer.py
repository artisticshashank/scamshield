from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest

from product_layer import GuestQuotaError, IdempotencyError, ProductStore, ProductStoreError, SupabaseRepository, verify_bearer


def test_guest_quota_commits_only_successful_scans_and_retries_idempotently() -> None:
    store = ProductStore()
    guest_id, _, _ = store.guest_for(None)
    first = store.reserve(guest_id, "one", "hash-one")
    store.commit(first, {"scan_id": "one"})
    retry = store.reserve(guest_id, "one", "hash-one")
    assert retry.status == "committed"
    assert store.commit(retry, {"scan_id": "other"}) == {"scan_id": "one"}

    second = store.reserve(guest_id, "two", "hash-two")
    store.rollback(second)
    third = store.reserve(guest_id, "three", "hash-three")
    store.commit(third, {"scan_id": "three"})
    with pytest.raises(GuestQuotaError):
        store.reserve(guest_id, "four", "hash-four")


def test_guest_quota_is_race_safe() -> None:
    store = ProductStore()
    guest_id, _, _ = store.guest_for(None)

    def reserve(index: int) -> bool:
        try:
            reservation = store.reserve(guest_id, str(index), str(index))
            store.commit(reservation, {"scan_id": str(index)})
            return True
        except GuestQuotaError:
            return False

    with ThreadPoolExecutor(max_workers=8) as executor:
        accepted = list(executor.map(reserve, range(8)))
    assert sum(accepted) == 2


def test_authenticated_idempotency_binds_request_to_payload() -> None:
    store = ProductStore()
    assert store.persist_user("user-a", "request-1", {"scan_id": "first"}, "https://a.example", "url") is None
    assert store.persist_user("user-a", "request-1", {"scan_id": "retry"}, "https://a.example", "url") == {
        "scan_id": "first"
    }
    with pytest.raises(IdempotencyError):
        store.persist_user("user-a", "request-1", {"scan_id": "other"}, "https://b.example", "url")
    assert store.persist_user("user-b", "request-1", {"scan_id": "user-b"}, "https://b.example", "url") is None



def test_supabase_persists_inconclusive_scores_as_null_not_zero() -> None:
    class FakeResponse:
        def __init__(self, value):
            self.value = value

        def raise_for_status(self) -> None:
            return None

        def json(self):
            return self.value

    class FakeClient:
        def __init__(self):
            self.posts = []

        def get(self, path, params=None):
            return FakeResponse([])

        def post(self, path, json=None, params=None, headers=None):
            self.posts.append((path, json))
            return FakeResponse([{"id": "scan-1"}] if path == "/scans" else [])

    repository = object.__new__(SupabaseRepository)
    repository.client = FakeClient()
    result = {
        "scan_id": "scan-1",
        "verdict": "inconclusive",
        "risk_score": None,
        "scan_results": [
            {
                "original_input": "https://example.com",
                "verdict": "inconclusive",
                "risk_score": None,
                "normalized_urls": [],
            }
        ],
    }

    repository.persist_user("user-1", "request-1", result, "https://example.com", "url")

    parent = next(payload for path, payload in repository.client.posts if path == "/scans")
    children = next(payload for path, payload in repository.client.posts if path == "/scan_urls")
    assert parent["risk_score"] is None
    assert children[0]["risk_score"] is None



def test_memory_history_returns_consistent_records_and_fetches_by_id() -> None:
    store = ProductStore()
    response = {"scan_id": "scan-123", "verdict": "dangerous", "risk_score": 100.0}

    assert store.persist_user("user-a", "request-1", response, "https://bad.example", "url") is None
    history = store.history("user-a")

    assert len(history) == 1
    assert history[0]["id"] == "scan-123"
    assert history[0]["response"] == response
    assert isinstance(history[0]["saved_at"], str)
    assert store.get_scan("user-a", "scan-123") == history[0]
    assert store.get_scan("user-b", "scan-123") is None



def test_blank_optional_jwt_issuer_does_not_reject_valid_supabase_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "test-only-jwt-secret"
    user_id = "00000000-0000-0000-0000-000000000001"
    token = jwt.encode(
        {
            "sub": user_id,
            "aud": "authenticated",
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        },
        secret,
        algorithm="HS256",
    )
    monkeypatch.setenv("SUPABASE_JWT_SECRET", secret)
    monkeypatch.setenv("SUPABASE_JWT_AUDIENCE", "authenticated")
    monkeypatch.setenv("SUPABASE_JWT_ISSUER", "   ")

    assert verify_bearer("Bearer " + token) == user_id



def test_supabase_transport_and_http_failures_are_normalized() -> None:
    class BrokenClient:
        def get(self, path, params=None):
            raise httpx.ConnectError("connection refused")

    repository = object.__new__(SupabaseRepository)
    repository.client = BrokenClient()

    with pytest.raises(ProductStoreError, match="database is unavailable"):
        repository.history("user-a")


def test_supabase_http_status_failure_is_normalized() -> None:
    class FailedResponse:
        status_code = 503
        text = "database unavailable"
        content = b"database unavailable"

        def raise_for_status(self):
            request = httpx.Request("GET", "https://supabase.example/rest/v1/scans")
            response = httpx.Response(503, request=request, text=self.text)
            raise httpx.HTTPStatusError("503 service unavailable", request=request, response=response)

    class FailedClient:
        def get(self, path, params=None):
            return FailedResponse()

    repository = object.__new__(SupabaseRepository)
    repository.client = FailedClient()

    with pytest.raises(ProductStoreError, match="rejected the request"):
        repository.history("user-a")



def test_product_store_uses_durable_mode_only_when_both_supabase_values_exist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SUPABASE_URL", "https://project.supabase.co")
    monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
    memory_store = ProductStore()
    assert memory_store.storage_mode == "memory"

    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "test-service-key")
    durable_store = ProductStore()
    assert durable_store.storage_mode == "supabase"
