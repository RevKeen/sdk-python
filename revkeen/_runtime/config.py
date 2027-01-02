from __future__ import annotations

import re
from enum import Enum
from typing import Mapping, Optional
from urllib.parse import urlsplit

import urllib3

from .errors import RevKeenConfigurationError
from .http import HTTPClient, positive_seconds

_SECRET_KEY = re.compile(r"rk_(live|sandbox)_[A-Za-z0-9_-]{8,}")
_MANAGED_HEADERS = frozenset(
    {
        "authorization",
        "idempotency-key",
        "x-api-key",
        "x-correlation-id",
        "x-request-id",
        "x-trace-id",
    }
)


class RevKeenEnvironment(Enum):
    PRODUCTION = "https://api.revkeen.com/v2"
    SANDBOX = "https://staging-api.revkeen.com/v2"


def build_http_client(
    *,
    api_key: Optional[str],
    access_token: Optional[str],
    environment: Optional[RevKeenEnvironment],
    base_url: Optional[str],
    connect_timeout: float,
    read_timeout: float,
    max_attempts: int,
    headers: Optional[Mapping[str, str]],
    pool_manager: Optional[urllib3.PoolManager],
) -> HTTPClient:
    if bool(api_key) == bool(access_token):
        raise RevKeenConfigurationError("Pass either api_key or access_token.")
    if environment is not None and base_url is not None:
        raise RevKeenConfigurationError("Pass either environment or base_url, not both.")
    if isinstance(max_attempts, bool) or max_attempts not in (1, 2, 3):
        raise RevKeenConfigurationError("max_attempts must be 1, 2 or 3.")
    for name in headers or {}:
        if name.lower() in _MANAGED_HEADERS:
            raise RevKeenConfigurationError(f"The SDK sets the {name} header itself.")

    if api_key:
        match = _SECRET_KEY.fullmatch(api_key)
        if match is None:
            raise RevKeenConfigurationError(
                "api_key must be a secret key, which starts with rk_live_ or rk_sandbox_."
            )
        credential = {"x-api-key": api_key}
        key_environment = (
            RevKeenEnvironment.PRODUCTION
            if match.group(1) == "live"
            else RevKeenEnvironment.SANDBOX
        )
        if environment not in (None, key_environment):
            raise RevKeenConfigurationError(
                f"This is a {key_environment.name.lower()} key, but environment is"
                f" {environment.name.lower()}."
            )
        environment = key_environment
    else:
        credential = {"authorization": f"Bearer {access_token}"}
        if environment is None and base_url is None:
            raise RevKeenConfigurationError("Pass environment with access_token.")

    if base_url is None:
        assert environment is not None
        base_url = environment.value

    return HTTPClient(
        base_url=_checked_base_url(base_url),
        headers={**(headers or {}), **credential},
        connect_timeout=positive_seconds("connect_timeout", connect_timeout),
        read_timeout=positive_seconds("read_timeout", read_timeout),
        max_attempts=max_attempts,
        pool_manager=pool_manager,
    )


def _checked_base_url(base_url: str) -> str:
    url = urlsplit(base_url)
    if url.scheme not in ("https", "http") or not url.hostname:
        raise RevKeenConfigurationError("base_url must be an absolute HTTP or HTTPS URL.")
    if url.username or url.password:
        raise RevKeenConfigurationError("base_url must not contain credentials.")
    if url.query or url.fragment:
        raise RevKeenConfigurationError("base_url must not contain a query or fragment.")
    return base_url.rstrip("/")
