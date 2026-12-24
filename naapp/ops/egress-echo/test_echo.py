"""The header-digest echo, run as its own process on a free local port.

Run: python3 -m unittest -q test_echo (from this folder; standard library only).
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ECHO = Path(__file__).resolve().parent / "echo.py"
TOKEN = "test-bearer-0f3a9c"  # a test value, as the echo's header requires
LIMIT = 65536
TIMEOUT_S = 1


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Echo(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.port = _free_port()
        cls.output = cls.enterClassContext(tempfile.TemporaryFile())
        cls.process = subprocess.Popen(
            [sys.executable, "-I", str(ECHO)],
            env={
                "PORT": str(cls.port),
                "PATH": os.environ.get("PATH", ""),
                "ECHO_TIMEOUT_S": str(TIMEOUT_S),
            },
            stdout=cls.output,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=1).close()
                break
            except OSError:
                if time.monotonic() > deadline or cls.process.poll() is not None:
                    raise
                time.sleep(0.05)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.process.terminate()
        cls.process.wait(timeout=10)

    def request(self, method, path, *, headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def written(self) -> bytes:
        self.output.seek(0)
        return self.output.read()

    def test_it_answers_the_method_the_path_and_a_digest_of_each_credential(
        self,
    ) -> None:
        status, raw = self.request(
            "POST",
            "/customer/charge?amount=10",
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "X-Api-Key": "test-key-77",
                "Content-Type": "application/json",
            },
            body=b"{}",
        )

        self.assertEqual(status, 200)
        answer = json.loads(raw)
        self.assertEqual(answer["method"], "POST")
        self.assertEqual(answer["path"], "/customer/charge")
        self.assertEqual(
            answer["credentials"],
            {
                "authorization": [
                    hashlib.sha256(f"Bearer {TOKEN}".encode()).hexdigest()
                ],
                "x-api-key": [hashlib.sha256(b"test-key-77").hexdigest()],
            },
        )

    def test_every_occurrence_of_a_repeated_header_is_reported(self) -> None:
        # A broker that added its Authorization beside the agent's shows two.
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.putrequest("GET", "/")
            connection.putheader("Authorization", "Bearer test-agent-1")
            connection.putheader("Authorization", f"Bearer {TOKEN}")
            connection.endheaders()
            answer = json.loads(connection.getresponse().read())
        finally:
            connection.close()

        self.assertEqual(
            answer["credentials"]["authorization"],
            [
                hashlib.sha256(b"Bearer test-agent-1").hexdigest(),
                hashlib.sha256(f"Bearer {TOKEN}".encode()).hexdigest(),
            ],
        )

    def test_an_idle_connection_is_closed_after_the_timeout(self) -> None:
        with socket.create_connection(("127.0.0.1", self.port)) as idle:
            idle.settimeout(TIMEOUT_S + 10)
            started = time.monotonic()
            self.assertEqual(idle.recv(1), b"")  # the server closed it
            self.assertLess(time.monotonic() - started, TIMEOUT_S + 10)

    def test_any_method_on_any_path_answers(self) -> None:
        for method in ("GET", "PUT", "PATCH", "DELETE"):
            status, raw = self.request(method, "/a/b")
            self.assertEqual(status, 200, method)
            self.assertEqual(json.loads(raw)["method"], method)
            self.assertEqual(json.loads(raw)["credentials"], {})

    def test_a_value_is_never_answered_or_written(self) -> None:
        values = [TOKEN, "test-cookie-31", "test-proxy-55"]
        _, raw = self.request(
            "GET",
            "/",
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Cookie": "session=test-cookie-31",
                "Proxy-Authorization": "Basic test-proxy-55",
            },
        )
        for value in values:
            self.assertNotIn(value.encode(), raw)
            self.assertNotIn(value.encode(), self.written())

    def test_an_oversized_request_is_refused_unread(self) -> None:
        status, _ = self.request("POST", "/", body=b"x" * (LIMIT + 1))
        self.assertEqual(status, 413)
        # The server still answers afterwards.
        status, _ = self.request("GET", "/")
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
