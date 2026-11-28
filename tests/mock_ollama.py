"""A tiny fake Ollama server for tests (no GPU, no model needed)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

ADVICE = {
    "summary": "Rebuild on the newest tag; most OS findings are fixed there.",
    "priority": "now",
    "recommended_base": "registry.access.redhat.com/ubi9/ubi-minimal:latest",
    "steps": [{"title": "Bump the base image", "detail": "Change FROM to ubi9-minimal."},
              {"title": "Rebuild the apps", "detail": "Rebuild and redeploy every app on it."}],
    "dockerfile": "FROM registry.access.redhat.com/ubi9/ubi-minimal:latest",
    "risks": ["glibc changes between majors"],
}


class _Handler(BaseHTTPRequestHandler):
    calls: ClassVar[list] = []

    def log_message(self, *args):
        pass

    def _send(self, code: int, body: dict):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/version":
            self._send(200, {"version": "0.12.0-mock"})
        elif self.path == "/api/tags":
            self._send(200, {"models": [{"name": "qwen2.5-coder:14b"}]})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(length) or b"{}")
        _Handler.calls.append(req)
        self._send(200, {"message": {"role": "assistant", "content": json.dumps(ADVICE)},
                         "done": True, "done_reason": "stop", "prompt_eval_count": 100, "eval_count": 50})


class MockOllama:
    def __enter__(self):
        _Handler.calls = []
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.calls = _Handler.calls
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()
