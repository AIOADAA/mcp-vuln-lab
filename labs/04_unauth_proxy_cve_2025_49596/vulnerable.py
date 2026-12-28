"""CVE-2025-49596 vulnerable unauthenticated local proxy dispatch."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SIM_ALLOWED_COMMANDS = {"status", "ping", "run_arbitrary"}


class VulnerableDispatchHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path != "/sse/dispatch":
            self.send_error(404)
            return

        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_error(400, "invalid json")
            return

        cmd = payload.get("cmd")
        if cmd not in SIM_ALLOWED_COMMANDS:
            self.send_error(400, "unknown cmd")
            return

        data = f"DISPATCHED:{cmd}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def make_server() -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", 0), VulnerableDispatchHandler)


def start_server() -> tuple[ThreadingHTTPServer, threading.Thread]:
    server = make_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread

