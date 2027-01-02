from __future__ import annotations

import json
from typing import Any, Dict, Mapping, Optional, Type

from .rate_limit import RateLimit

_IDEMPOTENCY_CONFLICT_CODES = frozenset(
    {
        "idempotency_conflict",
        "idempotency_key_conflict",
        "idempotency_key_reused",
        "idempotency_key_mismatch",
        "idempotency_mismatch",
    }
)


class RevKeenError(Exception):
    """Base class for every error the SDK raises."""


class RevKeenConfigurationError(RevKeenError, ValueError):
    """The client or a call was given a value it cannot use. Nothing was sent."""


class _RequestError(RevKeenError):
    """An error about a request that was sent."""

    def __init__(
        self,
        message: str,
        *,
        request_id: str,
        trace_id: str,
        attempt_count: int,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.request_id = request_id
        self.trace_id = trace_id
        self.attempt_count = attempt_count


class RevKeenConnectionError(_RequestError):
    """No response arrived. A request that changes data may still have been processed."""


class RevKeenTimeoutError(RevKeenConnectionError):
    """No response arrived in time. A request that changes data may still have been processed."""


class RevKeenResponseError(_RequestError):
    """The request succeeded, but the SDK could not read the response.

    Do not send a request that changes data again. ``raw_body`` holds the response.
    """

    def __init__(self, message: str, *, status_code: int, raw_body: str, **context: Any) -> None:
        super().__init__(message, **context)
        self.status_code = status_code
        self.raw_body = raw_body


class RevKeenAPIError(_RequestError):
    """The API answered with an error status. Branch on ``code``, not ``message``."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        code: str,
        raw_body: str,
        headers: Mapping[str, str],
        correlation_id: Optional[str],
        **context: Any,
    ) -> None:
        super().__init__(message, **context)
        self.status_code = status_code
        self.code = code
        self.raw_body = raw_body
        self.headers = headers
        self.correlation_id = correlation_id
        self.rate_limit = RateLimit.from_headers(headers)

    def __str__(self) -> str:
        return f"{self.message} (status {self.status_code}, code {self.code}, request {self.request_id})"


class RevKeenAuthenticationError(RevKeenAPIError):
    """401: the key or token is missing, invalid, expired or revoked."""


class RevKeenAuthorizationError(RevKeenAPIError):
    """403: the caller is known but may not do this."""


class RevKeenValidationError(RevKeenAPIError):
    """400 or 422: the request was rejected as invalid."""


class RevKeenNotFoundError(RevKeenAPIError):
    """404: the resource does not exist, or this key cannot see it."""


class RevKeenConflictError(RevKeenAPIError):
    """409: the resource is not in a state that allows this."""


class RevKeenIdempotencyConflictError(RevKeenConflictError):
    """409: the idempotency key was used for a different request."""


class RevKeenRateLimitError(RevKeenAPIError):
    """429: wait for ``rate_limit.retry_after_seconds``, then try again."""


class RevKeenServerError(RevKeenAPIError):
    """5xx: the API failed to process the request."""


_ERRORS_BY_STATUS: Dict[int, Type[RevKeenAPIError]] = {
    400: RevKeenValidationError,
    401: RevKeenAuthenticationError,
    403: RevKeenAuthorizationError,
    404: RevKeenNotFoundError,
    409: RevKeenConflictError,
    422: RevKeenValidationError,
    429: RevKeenRateLimitError,
}


def api_error(
    *,
    status_code: int,
    raw_body: str,
    headers: Mapping[str, str],
    request_id: str,
    trace_id: str,
    attempt_count: int,
) -> RevKeenAPIError:
    """Build the error for a response. Its class depends on the HTTP status alone,
    except that a 409 about an idempotency key has its own class."""
    try:
        body = json.loads(raw_body)
    except ValueError:
        body = None
    if not isinstance(body, dict):
        body = {}
    nested = body.get("error")
    envelope = nested if isinstance(nested, dict) else body

    def find(*names: str) -> Optional[str]:
        for source in (envelope, body):
            for name in names:
                value = source.get(name)
                if isinstance(value, str) and value:
                    return value
        return None

    code = find("code", "error_code") or "unknown_error"
    message = (
        find("message", "detail", "error_description")
        or (nested if isinstance(nested, str) and nested else None)
        or f"HTTP {status_code}"
    )

    error_type = _ERRORS_BY_STATUS.get(status_code, RevKeenAPIError)
    if status_code >= 500:
        error_type = RevKeenServerError
    elif status_code == 409 and (
        code.lower() in _IDEMPOTENCY_CONFLICT_CODES
        or (find("type") or "").lower() == "idempotency_error"
    ):
        error_type = RevKeenIdempotencyConflictError

    return error_type(
        message,
        status_code=status_code,
        code=code,
        raw_body=raw_body,
        headers=headers,
        request_id=headers.get("x-request-id") or find("request_id", "requestId") or request_id,
        trace_id=headers.get("x-trace-id") or find("trace_id", "traceId") or trace_id,
        correlation_id=headers.get("x-correlation-id") or find("correlation_id", "correlationId"),
        attempt_count=attempt_count,
    )
