"""CVE-2025-49596 patched local proxy dispatch with auth + origin checks."""

from __future__ import annotations

import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_COMMANDS = {"status", "ping"}


def _allowed_host_values(port: int) -> set[str]:
    return {f"127.0.0.1:{port}", f"localhost:{port}"}


def _allowed_origin_values(port: int) -> set[str]:
    return {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}


def _handler_factory(expected_token: str):
    class PatchedDispatchHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path != "/sse/dispatch":
                self.send_error(404)
                return

            port = self.server.server_port
            allowed_hosts = {value.lower() for value in _allowed_host_values(port)}
            allowed_origins = {value.lower() for value in _allowed_origin_values(port)}

            host = self.headers.get("Host", "").strip().lower()
            origin = self.headers.get("Origin", "").strip().lower()

            if host not in allowed_hosts:
                self.send_error(403, "forbidden host")
                return
            if origin not in allowed_origins:
                self.send_error(403, "forbidden origin")
                return

            auth = self.headers.get("Authorization", "")
            prefix = "Bearer "
            provided = auth[len(prefix) :].strip() if auth.startswith(prefix) else ""
            if not provided or not hmac.compare_digest(provided, expected_token):
                self.send_error(401, "invalid token")
                return

            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.send_error(400, "invalid json")
                return

            cmd = payload.get("cmd")
            if cmd not in ALLOWED_COMMANDS:
                self.send_error(403, "command blocked")
                return

            data = f"DISPATCHED:{cmd}".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args) -> None:  # noqa: A003
            return

    return PatchedDispatchHandler


def make_server() -> tuple[ThreadingHTTPServer, str]:
    token = secrets.token_urlsafe(24)
    handler = _handler_factory(token)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    return server, token


def start_server() -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    server, token = make_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, token

