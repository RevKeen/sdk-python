from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Mapping, Optional

_DIGITS = re.compile(r"[0-9]+")


@dataclass(frozen=True)
class RateLimit:
    """Rate-limit headers from a response. A header that was not sent is None, never 0."""

    limit: Optional[int] = None
    remaining: Optional[int] = None
    reset_at: Optional[datetime] = None
    retry_after_seconds: Optional[int] = None

    @classmethod
    def from_headers(cls, headers: Mapping[str, str]) -> RateLimit:
        reset = _non_negative_int(headers.get("x-ratelimit-reset"))
        return cls(
            limit=_non_negative_int(headers.get("x-ratelimit-limit")),
            remaining=_non_negative_int(headers.get("x-ratelimit-remaining")),
            reset_at=None if reset is None else _from_unix(reset),
            retry_after_seconds=_retry_after(headers.get("retry-after")),
        )


def _non_negative_int(value: Optional[str]) -> Optional[int]:
    value = (value or "").strip()
    return int(value) if len(value) <= 18 and _DIGITS.fullmatch(value) else None


def _from_unix(seconds: int) -> Optional[datetime]:
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _retry_after(value: Optional[str]) -> Optional[int]:
    seconds = _non_negative_int(value)
    if seconds is not None or not value:
        return seconds
    try:
        date = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    return max(0, int(date.timestamp() - time.time()))
