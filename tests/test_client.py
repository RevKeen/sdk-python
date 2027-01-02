from __future__ import annotations

import socket
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import pytest
from conftest import API, NO_CUSTOMERS, Reply
from pydantic import Field

import revkeen
from revkeen import (
    RequestOptions,
    RevKeen,
    RevKeenAPIError,
    RevKeenConfigurationError,
    RevKeenConnectionError,
    RevKeenEnvironment,
    RevKeenResponseError,
    RevKeenTimeoutError,
)
from revkeen._runtime.model import Model


class _Body(Model):
    name: Optional[str] = None
    display_name: Optional[str] = Field(default=None, alias="displayName")


KEY = "order-1001-refund"
UUID_1 = "3fa85f64-5717-4562-b3fc-2c963f66afa6"
ERROR = {"error": {"type": "api_error", "code": "boom", "message": "Broken"}}


def refund_body() -> Dict[str, Any]:
    return {"payment_id": UUID_1, "amount_minor": 500, "reason": "requested_by_customer"}


# Which environment a client talks to


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        ({"api_key": "rk_live_abcdefgh"}, "https://api.revkeen.com/v2"),
        ({"api_key": "rk_sandbox_abcdefgh"}, "https://staging-api.revkeen.com/v2"),
        (
            {"access_token": "rkoa_x", "environment": RevKeenEnvironment.PRODUCTION},
            "https://api.revkeen.com/v2",
        ),
        (
            {"api_key": "rk_live_abcdefgh", "base_url": "http://localhost:1/v2/"},
            "http://localhost:1/v2",
        ),
    ],
)
def test_base_url(settings: Dict[str, Any], expected: str) -> None:
    assert RevKeen(**settings)._http._base_url == expected


@pytest.mark.parametrize(
    "settings",
    [
        {},
        {"api_key": ""},
        {"api_key": "rk_live_abcdefgh", "access_token": "rkoa_x"},
        {"api_key": "rk_pk_live_abcdefgh"},
        {"api_key": "rk_live_abcdefgh\n"},
        {"api_key": "sk_live_abcdefgh"},
        {"api_key": "rk_live_abcdefgh", "environment": RevKeenEnvironment.SANDBOX},
        {"access_token": "rkoa_x"},
        {"api_key": "rk_live_abcdefgh", "base_url": "api.revkeen.com"},
        {"api_key": "rk_live_abcdefgh", "base_url": "https://user:pw@example.com"},
        {"api_key": "rk_live_abcdefgh", "base_url": "https://example.com?x=1"},
        {"api_key": "rk_live_abcdefgh", "headers": {"X-Api-Key": "other"}},
        {"api_key": "rk_live_abcdefgh", "max_attempts": 4},
        {"api_key": "rk_live_abcdefgh", "read_timeout": 0},
    ],
)
def test_rejects_unusable_settings(settings: Dict[str, Any]) -> None:
    with pytest.raises(RevKeenConfigurationError):
        RevKeen(**settings)


# What is sent


def test_get_request(client: RevKeen, api: API) -> None:
    client.customers.list(limit=5, search="a b&c")
    [request] = api.received
    assert (request.method, request.path) == ("GET", "/v2/customers")
    assert request.query == {"limit": "5", "search": "a b&c"}
    assert request.body is None
    assert request.headers["x-api-key"] == "rk_sandbox_test_key_123"
    assert "authorization" not in request.headers
    assert request.headers["user-agent"] == f"revkeen-sdk-python/{revkeen.__version__}"
    assert request.headers["x-revkeen-client"] == request.headers["user-agent"]
    assert request.headers["x-trace-id"] == request.headers["x-request-id"]
    assert uuid.UUID(request.headers["x-request-id"]).version == 4


def test_access_token(api: API) -> None:
    RevKeen(access_token="rkoa_token", base_url=api.url).customers.list()
    assert api.received[0].headers["authorization"] == "Bearer rkoa_token"
    assert "x-api-key" not in api.received[0].headers


def test_caller_supplied_ids(client: RevKeen, api: API) -> None:
    client.customers.list(request_options=RequestOptions(request_id="job-7", trace_id="trace-9"))
    assert api.received[0].headers["x-request-id"] == "job-7"
    assert api.received[0].headers["x-trace-id"] == "trace-9"
    with pytest.raises(RevKeenConfigurationError):
        RequestOptions(request_id="bad\r\nx-api-key: other")


def test_path_values_cannot_change_the_path(client: RevKeen, api: API) -> None:
    api.reply(Reply(404, ERROR))
    with pytest.raises(RevKeenAPIError):
        client.refunds.get("../customers?x=1")
    assert api.received[0].path == "/v2/refunds/..%2Fcustomers%3Fx%3D1"
    for value in ("", ".", ".."):
        with pytest.raises(RevKeenConfigurationError):
            client.refunds.get(value)
    assert len(api.received) == 1


def test_query_values(client: RevKeen, api: API) -> None:
    offset = timezone(timedelta(hours=2))
    client._http.request(
        "GET",
        "/x",
        query={
            "yes": True,
            "no": False,
            "none": None,
            "at": datetime(2026, 1, 2, 3, tzinfo=offset),
        },
    )
    assert api.received[0].query == {
        "yes": "true",
        "no": "false",
        "at": "2026-01-02T03:00:00+02:00",
    }
    with pytest.raises(RevKeenConfigurationError):
        client._http.request("GET", "/x", query={"at": datetime(2026, 1, 2)})


def test_body_keeps_missing_null_and_zero_apart(client: RevKeen, api: API) -> None:
    client._http.request("POST", "/x", body={"name": None, "extra": 0}, body_type=_Body)
    assert api.received[0].body == {"name": None, "extra": 0}
    client._http.request("POST", "/x", body=_Body(display_name="Ada"))
    assert api.received[1].body == {"displayName": "Ada"}
    assert api.received[1].headers["content-type"] == "application/json"


def test_free_form_body(client: RevKeen, api: API) -> None:
    client._http.request("POST", "/x", body={"any": [1, None]}, body_type=Dict[str, Any])
    assert api.received[0].body == {"any": [1, None]}


def test_invalid_body_is_not_sent(client: RevKeen, api: API) -> None:
    with pytest.raises(RevKeenConfigurationError):
        client.refunds.create({**refund_body(), "amount_minor": 5.5})
    assert api.received == []


# Retries


@pytest.mark.parametrize("status", [408, 425, 429, 500, 502, 503, 504])
def test_get_is_retried(client: RevKeen, api: API, delays: List[float], status: int) -> None:
    api.reply(Reply(status, ERROR), Reply(status, ERROR), Reply(body=NO_CUSTOMERS))
    response = client.customers.list_with_response()
    assert response.attempt_count == 3
    assert delays == [0.25, 0.5]
    assert len({request.headers["x-request-id"] for request in api.received}) == 1


@pytest.mark.parametrize("status", [400, 401, 403, 404, 409, 422, 501])
def test_other_statuses_are_not_retried(client: RevKeen, api: API, status: int) -> None:
    api.reply(Reply(status, ERROR))
    with pytest.raises(RevKeenAPIError):
        client.customers.list()
    assert len(api.received) == 1


def test_stops_after_three_attempts(client: RevKeen, api: API) -> None:
    api.reply(Reply(503, ERROR))
    with pytest.raises(RevKeenAPIError) as raised:
        client.customers.list()
    assert raised.value.attempt_count == len(api.received) == 3


@pytest.mark.parametrize(
    ("key", "attempts"),
    [(KEY, 3), (UUID_1, 3), (None, 1), ("short", 1), ("x" * 65, 1), ("has space 1", 1)],
)
def test_post_is_retried_only_with_a_usable_key(
    client: RevKeen, api: API, key: Any, attempts: int
) -> None:
    api.reply(Reply(503, ERROR))
    with pytest.raises(RevKeenAPIError):
        client.refunds.create(refund_body(), idempotency_key=key)
    assert len(api.received) == attempts
    assert {request.headers.get("idempotency-key") for request in api.received} == {key}


@pytest.mark.parametrize(
    ("method", "idempotent"),
    [("POST", False), ("PUT", True), ("PATCH", True), ("DELETE", True)],
)
def test_other_changes_are_never_retried(
    client: RevKeen, api: API, method: str, idempotent: bool
) -> None:
    for reply in (Reply(503, ERROR), Reply(drop_connection=True)):
        api.received.clear()
        api.reply(reply)
        with pytest.raises((RevKeenAPIError, RevKeenConnectionError)):
            client._http.request(
                method, "/x", headers={"Idempotency-Key": KEY}, idempotent=idempotent
            )
        assert len(api.received) == 1


@pytest.mark.parametrize(
    ("header", "delay"), [("1", 1.0), ("0", 0.25), ("60", 2.0), ("soon", 0.25)]
)
def test_retry_after(
    client: RevKeen, api: API, delays: List[float], header: str, delay: float
) -> None:
    api.reply(Reply(429, ERROR, {"Retry-After": header}), Reply(body=NO_CUSTOMERS))
    client.customers.list()
    assert delays == [delay]


def test_dropped_connection(client: RevKeen, api: API) -> None:
    api.reply(Reply(drop_connection=True), Reply(body=NO_CUSTOMERS))
    assert client.customers.list_with_response().attempt_count == 2
    api.reply(Reply(drop_connection=True))
    with pytest.raises(RevKeenConnectionError) as raised:
        client.customers.list()
    assert raised.value.attempt_count == 3
    assert raised.value.request_id


def test_max_attempts(client: RevKeen, api: API) -> None:
    api.reply(Reply(503, ERROR))
    with pytest.raises(RevKeenAPIError):
        client.customers.list(request_options=RequestOptions(max_attempts=1))
    assert len(api.received) == 1


def test_redirect_does_not_forward_the_key(client: RevKeen, api: API) -> None:
    api.reply(Reply(302, {}, {"Location": f"{api.url}/elsewhere"}))
    with pytest.raises(RevKeenAPIError) as raised:
        client.customers.list()
    assert raised.value.status_code == 302
    assert len(api.received) == 1


def test_read_timeout(delays: List[float]) -> None:
    with socket.create_server(("127.0.0.1", 0)) as silent:
        client = RevKeen(
            "rk_sandbox_test_key_123", base_url=f"http://127.0.0.1:{silent.getsockname()[1]}"
        )
        with pytest.raises(RevKeenTimeoutError) as raised:
            client.customers.list(request_options=RequestOptions(read_timeout=0.05))
    assert raised.value.attempt_count == 3


# Errors


@pytest.mark.parametrize(
    ("status", "error_type"),
    [
        (400, revkeen.RevKeenValidationError),
        (401, revkeen.RevKeenAuthenticationError),
        (402, RevKeenAPIError),
        (403, revkeen.RevKeenAuthorizationError),
        (404, revkeen.RevKeenNotFoundError),
        (409, revkeen.RevKeenConflictError),
        (422, revkeen.RevKeenValidationError),
        (429, revkeen.RevKeenRateLimitError),
        (500, revkeen.RevKeenServerError),
        (511, revkeen.RevKeenServerError),
    ],
)
def test_error_type_depends_on_the_status(
    client: RevKeen, api: API, status: int, error_type: type
) -> None:
    # The body claims another type, which must not change the class.
    api.reply(Reply(status, {"error": {"type": "authentication_error", "message": "No"}}))
    with pytest.raises(RevKeenAPIError) as raised:
        client.customers.list()
    assert type(raised.value) is error_type


@pytest.mark.parametrize(
    "body",
    [
        {"error": {"code": "idempotency_key_reused"}},
        {"error": "Key reused", "code": "IDEMPOTENCY_KEY_MISMATCH"},
        {"error": {"type": "idempotency_error"}},
    ],
)
def test_idempotency_conflict(client: RevKeen, api: API, body: Any) -> None:
    api.reply(Reply(409, body))
    with pytest.raises(revkeen.RevKeenIdempotencyConflictError):
        client.refunds.create(refund_body(), idempotency_key=KEY)
    assert len(api.received) == 1


def test_error_details(client: RevKeen, api: API) -> None:
    api.reply(
        Reply(
            403,
            {"error": {"code": "forbidden", "message": "Not allowed", "request_id": "from-body"}},
            {
                "X-Request-Id": "from-header",
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": "1700000000",
            },
        )
    )
    with pytest.raises(RevKeenAPIError) as raised:
        client.customers.list()
    error = raised.value
    assert (error.code, error.message, error.request_id) == (
        "forbidden",
        "Not allowed",
        "from-header",
    )
    assert error.rate_limit.remaining == 0
    assert error.rate_limit.limit is None
    assert error.rate_limit.reset_at == datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc)
    assert "Not allowed" in error.raw_body


@pytest.mark.parametrize(
    ("body", "code", "message"),
    [
        ({"error": "Plain message", "code": "FLAT"}, "FLAT", "Plain message"),
        (b"<html>Bad gateway</html>", "unknown_error", "HTTP 501"),
        (b"", "unknown_error", "HTTP 501"),
        ([1, 2], "unknown_error", "HTTP 501"),
    ],
)
def test_other_error_bodies(client: RevKeen, api: API, body: Any, code: str, message: str) -> None:
    api.reply(Reply(501, body))
    with pytest.raises(RevKeenAPIError) as raised:
        client.customers.list()
    assert (raised.value.code, raised.value.message) == (code, message)


def test_unreadable_success_says_the_request_succeeded(client: RevKeen, api: API) -> None:
    api.reply(Reply(201, {"unexpected": True}, {"X-Request-Id": "req-1"}))
    with pytest.raises(RevKeenResponseError) as raised:
        client.refunds.create(refund_body(), idempotency_key=KEY)
    assert raised.value.status_code == 201
    assert raised.value.request_id == "req-1"
    assert "unexpected" in raised.value.raw_body
    assert len(api.received) == 1
