"""Sends requests: authentication, timeouts, retries, request ids and errors.

The rules are RevKeen's shared SDK contract, packages/sdk-extras/runtime-contract.json.
"""

from __future__ import annotations

import json
import math
import random
import re
import time
import uuid
from dataclasses import dataclass
from datetime import date, datetime
from enum import Enum
from functools import lru_cache
from typing import Any, Callable, Dict, Generic, List, Mapping, Optional, Tuple, TypeVar, cast
from urllib.parse import quote, urlencode

import urllib3
from pydantic import BaseModel, TypeAdapter, ValidationError
from pydantic_core import to_jsonable_python

from .._version import __version__
from .errors import (
    RevKeenConfigurationError,
    RevKeenConnectionError,
    RevKeenResponseError,
    RevKeenTimeoutError,
    api_error,
)
from .rate_limit import RateLimit

T = TypeVar("T")

_RETRYABLE_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})
_INITIAL_DELAY_SECONDS = 0.25
_MAXIMUM_DELAY_SECONDS = 2.0
_IDEMPOTENCY_KEY = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[A-Za-z0-9_-]{8,64}"
)
_CORRELATION_ID = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
_CLIENT = f"revkeen-sdk-python/{__version__}"


@dataclass(frozen=True)
class RequestOptions:
    """Settings for one call. Anything left as None uses the client's setting."""

    connect_timeout: Optional[float] = None
    read_timeout: Optional[float] = None
    max_attempts: Optional[int] = None
    request_id: Optional[str] = None
    trace_id: Optional[str] = None

    def __post_init__(self) -> None:
        if self.connect_timeout is not None:
            positive_seconds("connect_timeout", self.connect_timeout)
        if self.read_timeout is not None:
            positive_seconds("read_timeout", self.read_timeout)
        if self.max_attempts is not None and (
            isinstance(self.max_attempts, bool) or self.max_attempts not in (1, 2, 3)
        ):
            raise RevKeenConfigurationError("max_attempts must be 1, 2 or 3.")
        for name in ("request_id", "trace_id"):
            value = getattr(self, name)
            if value is not None and not _CORRELATION_ID.fullmatch(value):
                raise RevKeenConfigurationError(f"{name} contains unsupported characters.")


@dataclass(frozen=True)
class APIResponse(Generic[T]):
    data: T
    status_code: int
    headers: Mapping[str, str]
    request_id: str
    attempt_count: int

    @property
    def rate_limit(self) -> RateLimit:
        return RateLimit.from_headers(self.headers)


class HTTPClient:
    def __init__(
        self,
        *,
        base_url: str,
        headers: Mapping[str, str],
        connect_timeout: float,
        read_timeout: float,
        max_attempts: int,
        pool_manager: Optional[urllib3.PoolManager] = None,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self._base_url = base_url
        self._headers = {
            "accept": "application/json",
            "user-agent": _CLIENT,
            "x-revkeen-client": _CLIENT,
            **{name.lower(): value for name, value in headers.items()},
        }
        self._defaults = RequestOptions(
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            max_attempts=max_attempts,
        )
        self._owns_pool = pool_manager is None
        self._pool = pool_manager or urllib3.PoolManager()
        self._sleep = sleep
        self._jitter = jitter

    def close(self) -> None:
        if self._owns_pool:
            self._pool.clear()

    def request(
        self,
        method: str,
        path: str,
        *,
        path_params: Optional[Mapping[str, Any]] = None,
        query: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, Optional[str]]] = None,
        body: Any = None,
        body_type: Any = None,
        response_type: Any = None,
        idempotent: bool = False,
        request_options: Optional[RequestOptions] = None,
    ) -> APIResponse[Any]:
        options = request_options or RequestOptions()
        url = self._base_url + _expand_path(path, path_params or {}) + _query_string(query or {})
        request_id = options.request_id or str(uuid.uuid4())
        trace_id = options.trace_id or request_id
        sent_headers: Dict[str, str] = {
            **self._headers,
            **{name.lower(): value for name, value in (headers or {}).items() if value is not None},
            "x-request-id": request_id,
            "x-trace-id": trace_id,
        }
        encoded_body = None
        if body is not None:
            encoded_body = _encode_body(body, body_type)
            sent_headers["content-type"] = "application/json"

        may_retry = method == "GET" or (
            method == "POST"
            and idempotent
            and _IDEMPOTENCY_KEY.fullmatch(sent_headers.get("idempotency-key", "")) is not None
        )
        max_attempts = options.max_attempts or cast(int, self._defaults.max_attempts)
        timeout = urllib3.Timeout(
            connect=options.connect_timeout or self._defaults.connect_timeout,
            read=options.read_timeout or self._defaults.read_timeout,
        )

        attempt = 0
        while True:
            attempt += 1
            last_attempt = not may_retry or attempt >= max_attempts
            try:
                # retries=False: urllib3 would otherwise retry by its own rules and
                # follow redirects, which could send the key to another host.
                response = self._pool.request(
                    method,
                    url,
                    body=encoded_body,
                    headers=sent_headers,
                    timeout=timeout,
                    retries=False,
                    redirect=False,
                )
            except urllib3.exceptions.HTTPError as failure:
                if last_attempt or isinstance(failure, urllib3.exceptions.SSLError):
                    timed_out = isinstance(failure, urllib3.exceptions.TimeoutError)
                    error_type = RevKeenTimeoutError if timed_out else RevKeenConnectionError
                    raise error_type(
                        f"{method} {path} failed: {failure}",
                        request_id=request_id,
                        trace_id=trace_id,
                        attempt_count=attempt,
                    ) from failure
                self._sleep(self._delay(attempt, None))
                continue

            if response.status in _RETRYABLE_STATUSES and not last_attempt:
                retry_after = RateLimit.from_headers(response.headers).retry_after_seconds
                self._sleep(self._delay(attempt, retry_after))
                continue

            raw_body = response.data.decode("utf-8", errors="replace")
            if not 200 <= response.status <= 299:
                raise api_error(
                    status_code=response.status,
                    raw_body=raw_body,
                    headers=response.headers,
                    request_id=request_id,
                    trace_id=trace_id,
                    attempt_count=attempt,
                )
            data = None
            if response_type is not None:
                try:
                    data = _adapter(response_type).validate_json(response.data)
                except ValidationError as failure:
                    raise RevKeenResponseError(
                        f"{method} {path} succeeded, but its response did not match this SDK"
                        f" version: {failure}",
                        status_code=response.status,
                        raw_body=raw_body,
                        request_id=response.headers.get("x-request-id") or request_id,
                        trace_id=trace_id,
                        attempt_count=attempt,
                    ) from failure
            return APIResponse(
                data=data,
                status_code=response.status,
                headers=response.headers,
                request_id=response.headers.get("x-request-id") or request_id,
                attempt_count=attempt,
            )

    def _delay(self, attempt: int, retry_after: Optional[int]) -> float:
        ceiling = min(_MAXIMUM_DELAY_SECONDS, _INITIAL_DELAY_SECONDS * 2 ** (attempt - 1))
        return min(max(self._jitter(0, ceiling), retry_after or 0), _MAXIMUM_DELAY_SECONDS)


@lru_cache(maxsize=None)
def _adapter(type_: Any) -> TypeAdapter[Any]:
    return TypeAdapter(type_)


def positive_seconds(name: str, value: float) -> float:
    if isinstance(value, bool) or not math.isfinite(value) or value <= 0:
        raise RevKeenConfigurationError(f"{name} must be a positive number of seconds.")
    return value


def _encode_body(body: Any, body_type: Any) -> bytes:
    if not isinstance(body, BaseModel):
        try:
            body = _adapter(body_type).validate_python(body)
        except ValidationError as failure:
            raise RevKeenConfigurationError(f"Invalid request body: {failure}") from failure
    # exclude_unset keeps a field that was left out apart from one set to None.
    if isinstance(body, BaseModel):
        payload = body.model_dump(mode="json", by_alias=True, exclude_unset=True)
    else:
        payload = to_jsonable_python(body)
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _expand_path(path: str, params: Mapping[str, Any]) -> str:
    for name, value in params.items():
        segment = _query_value(value)
        if segment in ("", ".", ".."):
            raise RevKeenConfigurationError(f"{name} must not be empty.")
        path = path.replace("{" + name + "}", quote(segment, safe=""))
    return path


def _query_string(query: Mapping[str, Any]) -> str:
    pairs: List[Tuple[str, str]] = [
        (name, _query_value(value)) for name, value in query.items() if value is not None
    ]
    return f"?{urlencode(pairs)}" if pairs else ""


def _query_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Enum):
        return str(value.value)
    if isinstance(value, datetime) and value.tzinfo is None:
        raise RevKeenConfigurationError("A datetime must include a UTC offset.")
    if isinstance(value, date):
        return value.isoformat()
    return str(value)
