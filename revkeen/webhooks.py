"""Webhook signature verification for the RevKeen Python SDK.

Pass the raw request body, before any JSON parsing or re-serialisation::

    from revkeen.webhooks import WebhookSignatureVerificationError, construct_event

    try:
        event = construct_event(
            request.get_data(),
            request.headers.get("X-Revkeen-Signature", ""),
            os.environ["REVKEEN_WEBHOOK_SECRET"],
        )
    except WebhookSignatureVerificationError as error:
        return {"error": error.code}, 400
"""

import hashlib
import hmac
import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, TypedDict, cast

if TYPE_CHECKING:
    from revkeen.webhook_event_types import WebhookEventType

__all__ = [
    "WEBHOOK_TOLERANCE_IN_SECONDS",
    "WebhookEvent",
    "WebhookEventData",
    "WebhookHeaders",
    "WebhookSignatureVerificationError",
    "WebhookSignatureVerificationErrorCode",
    "construct_event",
    "construct_event_with_headers",
    "extract_webhook_headers",
    "verify_signature",
]

WEBHOOK_TOLERANCE_IN_SECONDS = 300

# The TypeScript verifier's limit (Number.MAX_SAFE_INTEGER).
_MAX_SAFE_INTEGER = 2**53 - 1

WebhookSignatureVerificationErrorCode = Literal[
    "missing_signature",
    "invalid_signature_header",
    "invalid_timestamp",
    "timestamp_outside_tolerance",
    "invalid_signature_encoding",
    "signature_mismatch",
    "invalid_payload",
]


class WebhookSignatureVerificationError(Exception):
    """A delivery failed verification; ``code`` is a stable reason."""

    def __init__(self, code: WebhookSignatureVerificationErrorCode, message: str) -> None:
        super().__init__(message)
        self.code: WebhookSignatureVerificationErrorCode = code


class _WebhookEventDataBase(TypedDict):
    object: dict[str, Any]


class WebhookEventData(_WebhookEventDataBase, total=False):
    """The envelope's ``data``. Some events carry further sibling keys."""

    previous_attributes: dict[str, Any]
    truncated: bool  # the resource was too large and is reduced to its identity


class _WebhookEventBase(TypedDict):
    id: str
    object: Literal["event"]
    type: "WebhookEventType | str"
    created: int
    livemode: bool
    api_version: str
    data: WebhookEventData


class WebhookEvent(_WebhookEventBase, total=False):
    """The delivered event envelope."""

    account: str  # filled from the headers by construct_event_with_headers


@dataclass
class WebhookHeaders:
    """The RevKeen headers of one delivery. Only ``signature`` is authenticated."""

    signature: str
    version: str | None = None
    account: str | None = None
    event_id: str | None = None
    timestamp: str | None = None


def extract_webhook_headers(
    headers: Mapping[str, str | Sequence[str] | None],
) -> WebhookHeaders:
    """Read the RevKeen headers, matching names case-insensitively."""

    def get(name: str) -> str | None:
        for key, value in headers.items():
            if key.lower() == name:
                first = (
                    value if value is None or isinstance(value, str) else next(iter(value), None)
                )
                if first:
                    return first
        return None

    signature = get("x-revkeen-signature")
    if signature is None:
        raise WebhookSignatureVerificationError(
            "missing_signature",
            "Missing webhook signature header (X-Revkeen-Signature)",
        )

    return WebhookHeaders(
        signature=signature,
        version=get("x-revkeen-version"),
        account=get("x-revkeen-account"),
        event_id=get("x-revkeen-event-id"),
        timestamp=get("x-revkeen-timestamp"),
    )


def _parse_signature_header(header: str) -> tuple[int, list[bytes]]:
    """Parse ``t=<unix seconds>,v1=<hex>[,v1=<hex>...]``."""
    if not header:
        raise WebhookSignatureVerificationError(
            "missing_signature", "Missing webhook signature header"
        )

    timestamp_text: str | None = None
    signatures: list[str] = []
    for part in header.split(","):
        key, separator, value = part.partition("=")
        if not key or not separator or not value:
            raise WebhookSignatureVerificationError(
                "invalid_signature_header", "Invalid signature header format"
            )
        if key == "t":
            if timestamp_text is not None:
                raise WebhookSignatureVerificationError(
                    "invalid_signature_header",
                    "Invalid signature header: multiple timestamps",
                )
            timestamp_text = value
        elif key == "v1":
            signatures.append(value)

    if timestamp_text is None or not signatures:
        raise WebhookSignatureVerificationError(
            "invalid_signature_header",
            "Invalid signature header: missing timestamp or signature",
        )

    # int() alone would also take signs, spaces, underscores and non-ASCII digits.
    # The length check keeps it below Python's own limit on digits.
    digits = timestamp_text.lstrip("0")
    if (
        not re.fullmatch("[0-9]+", timestamp_text)
        or not 0 < len(digits) <= len(str(_MAX_SAFE_INTEGER))
        or int(digits) > _MAX_SAFE_INTEGER
    ):
        raise WebhookSignatureVerificationError(
            "invalid_timestamp", "Invalid signature header timestamp"
        )

    # bytes.fromhex() alone would skip whitespace.
    if not all(re.fullmatch("[0-9a-fA-F]{64}", signature) for signature in signatures):
        raise WebhookSignatureVerificationError(
            "invalid_signature_encoding",
            "Webhook signatures must be 64 hexadecimal characters",
        )

    return int(digits), [bytes.fromhex(signature) for signature in signatures]


def verify_signature(
    payload: bytes | str,
    signature: str,
    secret: str,
    *,
    tolerance: int = WEBHOOK_TOLERANCE_IN_SECONDS,
) -> bool:
    """Return ``True`` if ``signature`` authenticates ``payload``, otherwise raise.

    ``bytes`` are signed exactly as given; ``str`` is encoded as UTF-8.
    ``tolerance`` is the allowed clock difference in seconds, in either direction.
    """
    if type(tolerance) is not int or not 0 <= tolerance <= _MAX_SAFE_INTEGER:
        raise WebhookSignatureVerificationError(
            "invalid_timestamp",
            "Webhook timestamp tolerance must be a non-negative integer",
        )

    if not secret:
        # An empty secret would let anyone sign a delivery. This is a server
        # configuration fault, so it is not reported as a bad signature.
        raise ValueError("The webhook secret is empty")

    timestamp, candidates = _parse_signature_header(signature)

    difference = abs(int(time.time()) - timestamp)
    if difference > tolerance:
        raise WebhookSignatureVerificationError(
            "timestamp_outside_tolerance",
            f"Timestamp outside tolerance window ({difference}s > {tolerance}s). "
            "The webhook might be a replay attack, or your server's clock might be out of sync.",
        )

    try:
        body = payload.encode("utf-8") if isinstance(payload, str) else payload
    except UnicodeEncodeError as error:
        raise WebhookSignatureVerificationError(
            "invalid_payload", "Payload text cannot be encoded as UTF-8"
        ) from error

    expected = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode(), hashlib.sha256)
    expected.update(body)
    digest = expected.digest()
    if not any(hmac.compare_digest(digest, candidate) for candidate in candidates):
        raise WebhookSignatureVerificationError(
            "signature_mismatch",
            "Signature verification failed. "
            "Ensure you're using the correct webhook secret and the raw request body.",
        )

    return True


def _reject_constant(name: str) -> None:
    # json.loads accepts NaN and Infinity, which are not JSON.
    raise ValueError(f"{name} is not valid JSON")


def construct_event(
    payload: bytes | str,
    signature: str,
    secret: str,
    *,
    tolerance: int = WEBHOOK_TOLERANCE_IN_SECONDS,
) -> WebhookEvent:
    """Verify the signature, then parse the event."""
    verify_signature(payload, signature, secret, tolerance=tolerance)

    try:
        # Invalid UTF-8 becomes U+FFFD, as in the TypeScript SDK.
        text = payload if isinstance(payload, str) else payload.decode("utf-8", "replace")
        event = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as error:
        raise WebhookSignatureVerificationError(
            "invalid_payload", f"Invalid JSON payload: {error}"
        ) from error

    # Matches JavaScript truthiness: an empty object or array counts as present.
    if not isinstance(event, dict) or any(
        event.get(key) in (None, False, 0, "") for key in ("id", "type", "data")
    ):
        raise WebhookSignatureVerificationError("invalid_payload", "Invalid event structure")

    return cast(WebhookEvent, event)


def construct_event_with_headers(
    payload: bytes | str,
    headers: WebhookHeaders,
    secret: str,
    *,
    tolerance: int = WEBHOOK_TOLERANCE_IN_SECONDS,
) -> WebhookEvent:
    """Like :func:`construct_event`, filling gaps from the (unsigned) headers."""
    event = construct_event(payload, headers.signature, secret, tolerance=tolerance)

    event["api_version"] = event.get("api_version") or headers.version or "unknown"
    if not event.get("account") and headers.account:
        event["account"] = headers.account

    return event
