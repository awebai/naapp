"""A public test destination that answers with digests of the credentials it receives.

TEST VALUES ONLY. Never point a real or customer credential at it. The reply
gives the caller an unsalted SHA-256 of each value injected, which for a real or
low-entropy value (a password, say) is an offline guessing aid. This service
is for proving that a credential stored in Secrets reaches a destination
(aweb-aekp). It answers any method on any path with JSON naming the method,
the path without its query string, and a SHA-256 of every occurrence of each
credential-bearing header received (a list per name, in the order received). It never answers, logs or stores a header value or a body,
makes no outbound call, and keeps no state but a request counter.

Which headers count: those Secrets' injection kinds write
(naapp/secrets/src/aweb_secrets/injection.py):
- bearer and basic write ``Authorization``;
- sigv4 also writes ``X-Amz-Security-Token``;
- the header kind writes an owner-chosen name. The echo recognises those by
  the words in CREDENTIAL_WORDS (``X-API-Key``, ``X-Auth-Token``, ...). Give a
  test credential such a name, or it is not reported.
``Proxy-Authorization`` and ``Cookie`` are counted as well. The query kind puts
its value in the query string, which is stripped and not reported.

Run: PORT=8080 python3 echo.py (standard library only). A connection idle for
ECHO_TIMEOUT_S seconds (default 15) is closed. Callers wake a sleeping host with
a GET and wait for 200 before the call under test. Deploying: see DEPLOY.md.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

CREDENTIAL_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "x-amz-security-token"}
)
CREDENTIAL_WORDS = ("key", "token", "secret", "auth", "session", "password")
MAX_BODY_BYTES = 65536

_lock = threading.Lock()
_count = 0


def credential_header(name: str) -> bool:
    lowered = name.lower()
    return lowered in CREDENTIAL_HEADERS or any(
        word in lowered for word in CREDENTIAL_WORDS
    )


class Echo(BaseHTTPRequestHandler):
    # An idle or slow connection on this public threading server holds a thread
    # only this long.
    timeout = float(os.environ.get("ECHO_TIMEOUT_S", "15"))
    protocol_version = "HTTP/1.1"
    server_version = "egress-echo"
    sys_version = ""

    def _answer(self) -> None:
        global _count
        length = self.headers.get("Content-Length")
        try:
            size = int(length) if length is not None else 0
        except ValueError:
            size = MAX_BODY_BYTES + 1
        if size > MAX_BODY_BYTES or size < 0 or "Transfer-Encoding" in self.headers:
            # Refused unread; the connection closes so the unread body is dropped.
            self.close_connection = True
            self._send(
                413, {"error": "request_too_large", "max_body_bytes": MAX_BODY_BYTES}
            )
            return
        if size:
            self.rfile.read(size)  # read and dropped, never kept
        with _lock:
            _count += 1
            count = _count
        credentials: dict[str, list[str]] = {}
        for name, value in self.headers.items():
            if credential_header(name):
                digest = hashlib.sha256(value.encode("latin-1")).hexdigest()
                credentials.setdefault(name.lower(), []).append(digest)
        self._send(
            200,
            {
                "method": self.command,
                "path": urlsplit(self.path).path,
                "credentials": credentials,
                "count": count,
            },
        )

    def _send(self, status: int, body: dict) -> None:
        raw = json.dumps(body, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        """Nothing is logged: not the request line, a header or a body."""

    def log_request(self, code="-", size="-") -> None:
        """Nothing is logged."""

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _answer


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Echo)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
