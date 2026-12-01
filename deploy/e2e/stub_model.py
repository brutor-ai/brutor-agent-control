# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A stub model for the end-to-end runs: an OpenAI-compatible endpoint that
answers every chat completion with one fixed word, so a run needs no
provider and no provider key.

It answers only a caller that presents the key it was started with
(STUB_MODEL_KEY): the gateway's stored provider key. A workload's JWT-SVID
or a Brutor token reaching it would mean the gateway forwarded the agent's
credential, and is answered 401. `GET /stats` says how many completions it
served and how many callers it refused.

    GET  /health                 200
    GET  /v1/models              the one model
    POST /v1/chat/completions    the fixed answer
    GET  /stats                  {"completions": n, "refused": n}

Standard library only; listens on :8080.
"""

from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODEL = "brutor-e2e-stub"
ANSWER = "ready"
KEY = os.environ["STUB_MODEL_KEY"]
COUNTS = {"completions": 0, "refused": 0}
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # one line per request, no headers
        print(f"stub-model: {self.command} {self.path} {args[1] if len(args) > 1 else ''}", flush=True)

    def _answer(self, status: int, body: object) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _authorised(self) -> bool:
        if self.headers.get("Authorization") == f"Bearer {KEY}":
            return True
        with LOCK:
            COUNTS["refused"] += 1
        self._answer(401, {"error": {"message": "the stub model's key was not presented", "type": "auth"}})
        return False

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._answer(200, {"status": "ok"})
        elif self.path == "/stats":
            with LOCK:
                self._answer(200, dict(COUNTS))
        elif self.path.rstrip("/").endswith("/models"):
            if self._authorised():
                self._answer(200, {"object": "list", "data": [{"id": MODEL, "object": "model", "owned_by": "brutor-e2e"}]})
        else:
            self._answer(404, {"error": {"message": "not found"}})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        try:
            request = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._answer(400, {"error": {"message": "not JSON"}})
            return
        if not self.path.rstrip("/").endswith("/chat/completions"):
            self._answer(404, {"error": {"message": "not found"}})
            return
        if not self._authorised():
            return
        with LOCK:
            COUNTS["completions"] += 1
        prompt = sum(len(str(m.get("content", "")).split()) for m in request.get("messages") or [] if isinstance(m, dict))
        self._answer(200, {
            "id": f"chatcmpl-stub-{time.time_ns()}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": request.get("model") or MODEL,
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": ANSWER}}],
            "usage": {"prompt_tokens": prompt, "completion_tokens": 1, "total_tokens": prompt + 1},
        })


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
