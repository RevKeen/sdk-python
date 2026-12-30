import hashlib
import hmac
import json
import time
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from revkeen.webhooks import (
    WEBHOOK_TOLERANCE_IN_SECONDS,
    WebhookHeaders,
    WebhookSignatureVerificationError,
    construct_event,
    construct_event_with_headers,
    extract_webhook_headers,
    verify_signature,
)

FIXTURES = json.loads(
    (Path(__file__).parent / "fixtures" / "webhook-signature-fixtures.json").read_text("utf-8")
)
SECRET: str = FIXTURES["secret"]
RAW: str = FIXTURES["rawPayload"]
NOW: int = FIXTURES["verificationTime"]
VALID_HEADER: str = FIXTURES["valid"]["header"]
VALID_DIGEST: str = FIXTURES["valid"]["signature"]
ZEROS = "0" * 64


@pytest.fixture(autouse=True)
def frozen_time(monkeypatch: pytest.MonkeyPatch) -> None:
    # The fraction checks that the clock is floored to whole seconds.
    monkeypatch.setattr(time, "time", lambda: NOW + 0.9)


def digest(payload: bytes, timestamp: int = NOW, secret: str = SECRET) -> str:
    signed = str(timestamp).encode() + b"." + payload
    return hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()


def sign(payload: bytes | str, timestamp: int = NOW) -> str:
    body = payload.encode() if isinstance(payload, str) else payload
    return f"t={timestamp},v1={digest(body, timestamp)}"


def assert_code(code: str, function: Any, *args: Any, **kwargs: Any) -> None:
    with pytest.raises(WebhookSignatureVerificationError) as raised:
        function(*args, **kwargs)
    assert raised.value.code == code


def test_fixture_pins_the_signing_bytes() -> None:
    valid = FIXTURES["valid"]
    assert digest(RAW.encode(), valid["timestamp"]) == valid["signature"]


@pytest.mark.parametrize("payload", [RAW, RAW.encode()], ids=["str", "bytes"])
def test_accepts_the_valid_fixture(payload: bytes | str) -> None:
    tolerance = FIXTURES["toleranceSeconds"]
    assert verify_signature(payload, VALID_HEADER, SECRET, tolerance=tolerance) is None
    assert construct_event(payload, VALID_HEADER, SECRET) == json.loads(RAW)


@pytest.mark.parametrize("name", ["expired", "future"])
def test_rejects_the_expired_and_future_fixtures(name: str) -> None:
    assert_code(
        "timestamp_outside_tolerance",
        verify_signature,
        RAW,
        FIXTURES[name]["header"],
        SECRET,
        tolerance=FIXTURES["toleranceSeconds"],
    )


@pytest.mark.parametrize("name", ["tamperedPayload", "reserializedPayload"])
def test_rejects_a_changed_body(name: str) -> None:
    assert_code("signature_mismatch", verify_signature, FIXTURES[name], VALID_HEADER, SECRET)
    assert_code("signature_mismatch", construct_event, FIXTURES[name], VALID_HEADER, SECRET)


def test_rejects_the_wrong_secret() -> None:
    assert_code("signature_mismatch", verify_signature, RAW, VALID_HEADER, "rk_wh_other")


def test_does_not_parse_an_unverified_body(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("parsed before verifying")

    monkeypatch.setattr(json, "loads", fail)
    assert_code("signature_mismatch", construct_event, "not-json", VALID_HEADER, SECRET)


@pytest.mark.parametrize(
    "signatures",
    [
        f"v1={ZEROS},v1={VALID_DIGEST}",
        f"v1={VALID_DIGEST},v1={ZEROS}",
        f"v1={VALID_DIGEST.upper()}",
        f"v0=old,v1={VALID_DIGEST}",
    ],
    ids=["second-matches", "first-matches", "uppercase", "unknown-key"],
)
def test_accepts_any_matching_v1_signature(signatures: str) -> None:
    verify_signature(RAW, f"t={FIXTURES['valid']['timestamp']},{signatures}", SECRET)


@pytest.mark.parametrize("sign_of_offset", [-1, 1], ids=["past", "future"])
@pytest.mark.parametrize("tolerance", [0, 10, WEBHOOK_TOLERANCE_IN_SECONDS])
def test_tolerance_boundary(tolerance: int, sign_of_offset: int) -> None:
    inside = NOW + sign_of_offset * tolerance
    verify_signature(RAW, sign(RAW, inside), SECRET, tolerance=tolerance)

    outside = inside + sign_of_offset
    assert_code(
        "timestamp_outside_tolerance",
        verify_signature,
        RAW,
        sign(RAW, outside),
        SECRET,
        tolerance=tolerance,
    )


def test_default_tolerance_is_300_seconds() -> None:
    assert WEBHOOK_TOLERANCE_IN_SECONDS == 300
    construct_event(RAW, sign(RAW, NOW - 300), SECRET)
    assert_code("timestamp_outside_tolerance", construct_event, RAW, sign(RAW, NOW - 301), SECRET)


def test_every_entry_point_passes_tolerance_zero_through() -> None:
    header = sign(RAW, NOW - 1)
    for function, signature in (
        (verify_signature, header),
        (construct_event, header),
        (construct_event_with_headers, WebhookHeaders(header)),
    ):
        assert_code("timestamp_outside_tolerance", function, RAW, signature, SECRET, tolerance=0)


@pytest.mark.parametrize("tolerance", [-1, 1.5, True, None, 2**53])
def test_rejects_an_invalid_tolerance(tolerance: Any) -> None:
    assert_code("invalid_timestamp", verify_signature, RAW, sign(RAW), SECRET, tolerance=tolerance)


@pytest.mark.parametrize(
    ("header", "code"),
    [
        ("", "missing_signature"),
        ("garbage", "invalid_signature_header"),
        (f"t={NOW},v1", "invalid_signature_header"),
        (f"{sign(RAW)},", "invalid_signature_header"),
        (f"{sign(RAW)},=x", "invalid_signature_header"),
        (f"{sign(RAW)},v0=", "invalid_signature_header"),
        (f"v1={ZEROS}", "invalid_signature_header"),
        (f"t={NOW}", "invalid_signature_header"),
        (f"t={NOW}, v1={ZEROS}", "invalid_signature_header"),
        (f"t={NOW},{sign(RAW)}", "invalid_signature_header"),
        (f"t=abc,v1={ZEROS}", "invalid_timestamp"),
        (f"t=1.5,v1={ZEROS}", "invalid_timestamp"),
        (f"t=1e9,v1={ZEROS}", "invalid_timestamp"),
        (f"t=-1,v1={ZEROS}", "invalid_timestamp"),
        (f"t=+{NOW},v1={ZEROS}", "invalid_timestamp"),
        (f"t= {NOW},v1={ZEROS}", "invalid_timestamp"),
        (f"t={NOW}\n,v1={ZEROS}", "invalid_timestamp"),
        (f"t=1_700_000_120,v1={ZEROS}", "invalid_timestamp"),
        (f"t=\u0661\u0662,v1={ZEROS}", "invalid_timestamp"),
        (f"t=0,v1={ZEROS}", "invalid_timestamp"),
        (f"t={2**53},v1={ZEROS}", "invalid_timestamp"),
        (f"t={'9' * 5000},v1={ZEROS}", "invalid_timestamp"),
        (f"t={NOW},v1=xyz", "invalid_signature_encoding"),
        (f"t={NOW},v1={'0' * 63}", "invalid_signature_encoding"),
        (f"t={NOW},v1={'0' * 65}", "invalid_signature_encoding"),
        (f"t={NOW},v1={'0' * 63}g", "invalid_signature_encoding"),
        (f"{sign(RAW)}\n", "invalid_signature_encoding"),
        (f"{sign(RAW)},v1=xyz", "invalid_signature_encoding"),
        (f"t={NOW},v1={ZEROS}", "signature_mismatch"),
    ],
)
def test_rejects_a_bad_signature_header(header: str, code: str) -> None:
    assert_code(code, verify_signature, RAW, header, SECRET)


def test_leading_zeros_are_signed_as_the_number() -> None:
    header = f"t={'0' * 5000}{NOW},v1={digest(RAW.encode())}"
    verify_signature(RAW, header, SECRET)


def test_signs_non_utf8_bytes_exactly_as_given() -> None:
    payload = b'{"id":"evt_1","type":"invoice.paid","data":{"object":{"name":"\xff"}}}'
    header = sign(payload)

    verify_signature(payload, header, SECRET)
    event = construct_event(payload, header, SECRET)
    assert event["data"]["object"]["name"] == "\ufffd"

    # Both bytes decode to U+FFFD, so only the raw bytes tell them apart.
    changed = payload.replace(b"\xff", b"\xfe")
    assert_code("signature_mismatch", verify_signature, changed, header, SECRET)


@pytest.mark.parametrize(
    "payload",
    [
        b"\xff\xfe",
        "not-json",
        '{"id":',
        "null",
        "[]",
        "5",
        '"event"',
        "[" * 100_000,
        "\ufeff" + RAW,
        RAW.encode("utf-16"),
        '{"id":"e","type":"t","data":{"object":NaN}}',
        '{"type":"t","data":{}}',
        '{"id":"e","data":{}}',
        '{"id":"e","type":"t"}',
        '{"id":"","type":"t","data":{}}',
        '{"id":"e","type":"t","data":null}',
    ],
)
def test_rejects_a_signed_invalid_payload(payload: bytes | str) -> None:
    assert_code("invalid_payload", construct_event, payload, sign(payload), SECRET)


def test_rejects_text_that_is_not_encodable() -> None:
    assert_code("invalid_payload", verify_signature, "\ud800", sign(b""), SECRET)


def test_empty_data_counts_as_present() -> None:
    payload = '{"id":"e","type":"t","data":{}}'
    assert construct_event(payload, sign(payload), SECRET)["data"] == {}


@pytest.mark.parametrize("transform", [str.lower, str.upper, str.title])
def test_extracts_headers_in_any_case(transform: Any) -> None:
    headers = {
        transform("X-Revkeen-Signature"): VALID_HEADER,
        transform("X-Revkeen-Version"): "2026-01-01",
        transform("X-Revkeen-Account"): "acct_1",
        transform("X-Revkeen-Event-Id"): "evt_123",
        transform("X-Revkeen-Timestamp"): "1700000000",
    }
    assert extract_webhook_headers(MappingProxyType(headers)) == WebhookHeaders(
        signature=VALID_HEADER,
        version="2026-01-01",
        account="acct_1",
        event_id="evt_123",
        timestamp="1700000000",
    )


def test_extracts_the_first_of_a_list_of_values() -> None:
    headers = {"x-revkeen-signature": [VALID_HEADER, "other"], "x-revkeen-account": []}
    assert extract_webhook_headers(headers) == WebhookHeaders(VALID_HEADER)


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"x-other-signature": VALID_HEADER},
        {"x-revkeen-signature": ""},
        {"x-revkeen-signature": None},
        {"x-revkeen-signature": []},
    ],
)
def test_reports_a_missing_signature_header(headers: dict[str, Any]) -> None:
    assert_code("missing_signature", extract_webhook_headers, headers)


def test_headers_fill_missing_event_metadata() -> None:
    headers = WebhookHeaders(VALID_HEADER, version="2026-01-01", account="acct_1")
    event = construct_event_with_headers(RAW, headers, SECRET)
    assert event["api_version"] == "2026-01-01"
    assert event["account"] == "acct_1"


def test_headers_do_not_override_signed_metadata() -> None:
    payload = '{"id":"e","type":"t","data":{},"api_version":"signed","account":"acct_signed"}'
    headers = WebhookHeaders(sign(payload), version="header", account="acct_header")
    event = construct_event_with_headers(payload, headers, SECRET)
    assert event["api_version"] == "signed"
    assert event["account"] == "acct_signed"


def test_api_version_falls_back_to_unknown() -> None:
    event = construct_event_with_headers(RAW, WebhookHeaders(VALID_HEADER), SECRET)
    assert event["api_version"] == "unknown"
    assert "account" not in event


def test_with_headers_verifies_the_body() -> None:
    assert_code(
        "signature_mismatch",
        construct_event_with_headers,
        FIXTURES["tamperedPayload"],
        WebhookHeaders(VALID_HEADER),
        SECRET,
    )


def test_an_empty_secret_is_a_configuration_error() -> None:
    header = f"t={NOW},v1={digest(b'{}', secret='')}"
    with pytest.raises(ValueError, match="secret is empty"):
        verify_signature(b"{}", header, "")
