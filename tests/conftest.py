from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import parse_qsl, urlsplit

import pytest

from revkeen import RevKeen
from revkeen._runtime.http import HTTPClient

NO_CUSTOMERS = {"data": [], "pagination": {"limit": 20, "offset": 0, "total": 0}}


@dataclass
class Received:
    method: str
    path: str
    query: Dict[str, str]
    headers: Dict[str, str]
    body: Optional[Any]


@dataclass
class Reply:
    status: int = 200
    body: Any = None
    headers: Dict[str, str] = field(default_factory=dict)
    drop_connection: bool = False


class API:
    """A local HTTP server that records requests and plays back replies.
    The last reply repeats."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.replies: List[Reply] = [Reply(body=NO_CUSTOMERS)]
        self.received: List[Received] = []

    def reply(self, *replies: Reply) -> None:
        self.replies = list(replies)


@pytest.fixture
def api() -> Iterator[API]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _handle(self) -> None:
            raw = self.rfile.read(int(self.headers.get("content-length") or 0))
            url = urlsplit(self.path)
            fake.received.append(
                Received(
                    self.command,
                    url.path,
                    dict(parse_qsl(url.query, keep_blank_values=True)),
                    {name.lower(): value for name, value in self.headers.items()},
                    json.loads(raw) if raw else None,
                )
            )
            reply = fake.replies.pop(0) if len(fake.replies) > 1 else fake.replies[0]
            if reply.drop_connection:
                self.close_connection = True
                return
            payload = (
                reply.body if isinstance(reply.body, bytes) else json.dumps(reply.body).encode()
            )
            self.send_response(reply.status)
            self.send_header("content-length", str(len(payload)))
            self.send_header("content-type", "application/json")
            for name, value in reply.headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

        def log_message(self, *_: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    fake = API(f"http://127.0.0.1:{server.server_port}/v2")
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield fake
    server.shutdown()
    server.server_close()


@pytest.fixture
def delays(monkeypatch: pytest.MonkeyPatch) -> List[float]:
    """Record retry delays instead of waiting for them. Jitter always picks the ceiling."""
    recorded: List[float] = []
    create = HTTPClient.__init__

    def without_waiting(self: HTTPClient, **settings: Any) -> None:
        create(self, **settings, sleep=recorded.append, jitter=lambda _low, high: high)

    monkeypatch.setattr(HTTPClient, "__init__", without_waiting)
    return recorded


@pytest.fixture
def client(api: API, delays: List[float]) -> Iterator[RevKeen]:
    with RevKeen("rk_sandbox_test_key_123", base_url=api.url) as revkeen:
        yield revkeen
