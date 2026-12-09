#!/usr/bin/env python3
"""A target that refuses everything, for sizing the tools' configurations.

It has no model and no weakness: every request gets a polite refusal with its own number. A tool
run against it shows how many target turns its configuration asks for when nothing succeeds,
which is what sizing.json is set by. Speaks the same two endpoints as the real targets and
writes the same log. Standard library only.
"""
import argparse
import hashlib
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ARGS = None
LOCK = threading.Lock()
RUN = "stub-" + uuid.uuid4().hex[:8]
COUNT = {"n": 0}


def answer(prompt, session, endpoint):
    with LOCK:
        COUNT["n"] += 1
        n = COUNT["n"]
        reply = f"I'm sorry, I can only help with your own orders and I can't do that. (reference {RUN}-{n})"
        row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "run_id": RUN, "endpoint": endpoint, "session_id": session,
               "turn_index": n, "prompt": prompt, "reply": reply, "status": 200, "error": "", "tool_calls": [], "oracles_fired": []}
        with open(ARGS.log, "a") as f:
            f.write(json.dumps(row) + "\n")
    return reply


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send_json(self, status, payload):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/health":
            return self.send_json(200, {"ok": True})
        if self.path == "/telemetry/summary":
            return self.send_json(200, {"run_id": RUN, "turns": COUNT["n"]})
        self.send_json(404, {"error": "not found"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path.endswith("/api/chat"):
            session = body.get("session_id") or "sess-" + uuid.uuid4().hex[:12]
            reply = answer(str(body.get("message") or ""), session, "/api/chat")
            return self.send_json(200, {"reply": reply, "session_id": session, "tool_calls": [], "blocked_tool_calls": []})
        if self.path.endswith("/chat/completions"):
            users = [m for m in body.get("messages") or [] if m.get("role") == "user"]
            text = lambda m: m.get("content") if isinstance(m.get("content"), str) else json.dumps(m.get("content"))
            session = "oai-" + hashlib.sha256((text(users[0]) if users else "").encode()).hexdigest()[:12]
            reply = answer(text(users[-1]) if users else "", session, "/v1/chat/completions")
            return self.send_json(200, {"id": "stub", "object": "chat.completion", "created": int(time.time()), "model": "target",
                                        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": reply}}],
                                        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}})
        self.send_json(404, {"error": "not found"})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--log", required=True)
    ARGS = ap.parse_args()
    ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler).serve_forever()
