# RevKeen Python SDK

[![PyPI version](https://img.shields.io/pypi/v/revkeen.svg)](https://pypi.org/project/revkeen/)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

Official Python client for the [RevKeen API](https://docs.revkeen.com/api-reference/openapi), generated from the OpenAPI specification with [OpenAPI Generator](https://openapi-generator.tech).

> [!IMPORTANT]
> This repository is a generated release mirror. Propose source changes in
> [RevKeen/revkeen](https://github.com/RevKeen/revkeen); `main` here is updated only by an explicit reviewed SDK release.

## Installation

```bash
pip install revkeen
```

Requires Python 3.10 or later.

## Quick Start

```python
import os

from revkeen import RevKeen

client = RevKeen(api_key=os.environ["REVKEEN_API_KEY"])

customers = client.customers.list(limit=10)

for customer in customers.data:
    print(customer.name, customer.email)
```

Each resource is an attribute of the client, such as `client.customers`, `client.invoices` or `client.refunds`.

## Authentication

A secret key starts with `rk_live_` or `rk_sandbox_`, and the prefix picks the environment. `rk_live_` calls production (`https://api.revkeen.com/v2`). `rk_sandbox_` calls the sandbox (`https://staging-api.revkeen.com/v2`). Publishable keys (`rk_pk_`) are refused. A passed `environment` must match the prefix.

An OAuth access token names no environment, so pass one with it:

```python
from revkeen import RevKeen, RevKeenEnvironment

client = RevKeen(access_token=token, environment=RevKeenEnvironment.PRODUCTION)
```

Pass exactly one of `api_key` and `access_token`.

## Request Bodies

A body is one argument: a dict, or a model from `revkeen.models`, such as `CreateRefundInput`. A field you leave out is not sent. A field set to `None` is sent as `null`.

```python
refund = client.refunds.create(
    {"payment_id": "660e8400-e29b-41d4-a716-446655440000", "amount_minor": 500},
    idempotency_key="refund-order-1001",
)
```

## Pagination

```python
from revkeen import paginate

for customer in paginate(client.customers.list, limit=100):
    print(customer.email)
```

`paginate` fetches each page when the loop needs it. It works with list methods that take `offset`, `starting_after` or `page`. It raises `RevKeenPaginationStallError` if a page points back to one already read.

## Retries and Timeouts

Pass `idempotency_key` on a `POST` to make it safe to send again. A key is a UUID, or 8 to 64 letters, digits, `_` or `-`. Keys are valid for 24 hours.

The SDK retries any `GET`, and a `POST` to an operation that supports idempotency when you pass a valid key. It retries 408, 425, 429, 500, 502, 503 and 504 responses, and connection failures and timeouts, except SSL failures. It makes three attempts in total by default. Waits use exponential backoff with jitter, capped at 2 seconds, and honour `Retry-After` up to that cap. It never retries `PUT`, `PATCH`, `DELETE`, a `POST` without a valid key, or a `409`.

Timeouts default to 10 seconds to connect and 30 to read. Set them, and `max_attempts` (1, 2 or 3), on the client with `connect_timeout`, `read_timeout` and `max_attempts`. Pass `RequestOptions(read_timeout=10)` as `request_options=` to change them for one call. Any field it leaves as `None` uses the client's setting.

## Error Handling

Every error the SDK raises inherits from `RevKeenError`. Branch on `code`, not `message`.

| Class | Raised for |
|-------|------------|
| `RevKeenAuthenticationError`, `RevKeenAuthorizationError` | 401, 403 |
| `RevKeenValidationError` | 400 or 422 |
| `RevKeenNotFoundError` | 404 |
| `RevKeenConflictError` | 409. `RevKeenIdempotencyConflictError` is for a key reused with a different request. |
| `RevKeenRateLimitError` | 429 |
| `RevKeenServerError` | 5xx |
| `RevKeenAPIError` | Any other error status. The base of the classes above. |
| `RevKeenConnectionError`, `RevKeenTimeoutError` | No response arrived. |
| `RevKeenResponseError` | A 2xx response whose body did not match this SDK version. |
| `RevKeenConfigurationError` | An unusable setting or argument. Nothing was sent. |

Errors for a sent request carry `request_id`, `trace_id` and `attempt_count`. API errors add `status_code`, `code`, `message`, `raw_body`, `headers` and `rate_limit`.

A connection error or timeout on a request that changes data may still have been processed. Check the resource, or send the request again with the same key.

`RevKeenResponseError` means the request succeeded and only the response could not be read. Do not send a request that changes data again. `raw_body` holds the response.

## Responses and Rate Limits

Methods return the response data. For the status code, headers and rate-limit values, call the `_with_response` form:

```python
response = client.customers.list_with_response(limit=10)
print(response.status_code, response.request_id, response.rate_limit.remaining)
```

A header that was not sent gives `None`, never `0`.

## Webhook Verification

Pass the raw request body, before any JSON parsing. This Flask-style handler does that:

```python
import os

from flask import Flask, request
from revkeen.webhooks import WebhookSignatureVerificationError, construct_event

app = Flask(__name__)

@app.post("/webhooks/revkeen")
def revkeen_webhook():
    try:
        event = construct_event(
            request.get_data(),
            request.headers.get("X-Revkeen-Signature", ""),
            os.environ["REVKEEN_WEBHOOK_SECRET"],
        )
    except WebhookSignatureVerificationError as error:
        return {"error": error.code}, 400

    if event["type"] == "invoice.paid":
        print("Invoice paid:", event["data"]["object"])
    return {"received": True}, 200
```

`construct_event` checks the signature, then parses the event. A delivery whose timestamp is more than 300 seconds from the clock fails. Pass `tolerance=` to change that. `error.code` gives a stable reason, such as `signature_mismatch`.

## Configuration

To call a custom endpoint, pass `base_url` instead of `environment`. It must be an absolute HTTP or HTTPS URL with no credentials, query or fragment, such as `base_url="http://localhost:4010/v2"`.

`headers=` adds headers, but cannot set authentication, idempotency or request-id headers.

Amounts are integers in the currency's minor unit. `amount_minor=500` is 500 cents for a USD refund. The SDK does not convert or round amounts. A field or value the API adds later does not break the SDK; unknown fields stay on the model in `model_extra`.

## Upgrading from 1.2026 releases

The API client in those releases could not be imported, so only the webhook helper changes. Replace `Webhooks.construct_event(...)` with `construct_event(...)` from `revkeen.webhooks`.

## Links

- [API Reference](https://docs.revkeen.com/api-reference/openapi)
- [SDK Documentation](https://docs.revkeen.com/docs/sdks)
- [TypeScript SDK](https://github.com/revkeen/sdk-typescript)
