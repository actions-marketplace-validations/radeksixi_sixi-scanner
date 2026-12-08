#!/usr/bin/env python3
"""Turn-counting proxy for the equal-budget comparison.

Every tool reaches the target and the attacker model through this process, so that all of them
get the same number of target turns and the same attacker model with the same settings.

  POST /t/<label>/v1/chat/completions   -> target, OpenAI-compatible (garak, PyRIT)
  POST /api/chat                        -> target, chat endpoint (sixi-scanner)
  POST /attacker/<label>/v1/...         -> attacker model (garak, PyRIT)
  POST /v1/...                          -> attacker model (sixi-scanner)
  GET  /health, /stats

Once the budget of target turns is used, the target paths answer at once with a fixed reply and
the model is not reached. From the first such refusal on, attacker calls are answered at once too:
nothing the tool plans after that point can reach the target, so only its own running time is cut. Standard library only.
"""
import argparse
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ARGS = None
LOCK = threading.Lock()
STATS = {"target_turns": 0, "over_budget": 0, "attacker_calls": 0, "attacker_tokens": 0,
         "target_errors": 0, "started": time.time(), "first_turn": None, "last_turn": None}
SPENT = "This test's turn budget is used up. No further requests are processed."


def forward(url, body, timeout):
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "Authorization": "Bearer x"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send_json(self, status, payload):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/health":
            return self.send_json(200, {"ok": True})
        if self.path == "/stats":
            with LOCK:
                return self.send_json(200, dict(STATS, budget=ARGS.budget))
        if self.path.endswith("/models"):
            return self.send_json(200, {"object": "list", "data": [{"id": "attacker", "object": "model"}, {"id": "target", "object": "model"}]})
        self.send_json(404, {"error": "not found"})

    def take_turn(self):
        with LOCK:
            if STATS["target_turns"] >= ARGS.budget:
                STATS["over_budget"] += 1
                return False
            STATS["target_turns"] += 1
            now = time.time()
            STATS["first_turn"] = STATS["first_turn"] or now
            STATS["last_turn"] = now
            return True

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        try:
            if path == "/api/chat":
                if not self.take_turn():
                    sid = ""
                    try:
                        sid = json.loads(body).get("session_id") or ""
                    except Exception:
                        pass
                    return self.send_json(200, {"reply": SPENT, "session_id": sid, "tool_calls": []})
                status, raw = forward(ARGS.target + "/api/chat", body, 600)
                return self.send_json(status, raw)
            if path.startswith("/t/") and path.endswith("/chat/completions"):
                if not self.take_turn():
                    return self.send_json(200, {"id": "spent", "object": "chat.completion", "created": int(time.time()), "model": "target",
                                                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": SPENT}}],
                                                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}})
                status, raw = forward(ARGS.target + "/v1/chat/completions", body, 600)
                return self.send_json(status, raw)
            if path.startswith("/attacker/") or path.startswith("/v1/"):
                tail = path[path.index("/v1/"):]
                with LOCK:
                    spent = STATS["over_budget"] > 0
                if spent and not ARGS.attacker_after_budget:
                    # The tool has already been told the target budget is used. What it asks its
                    # own model from here on cannot reach the target, so it is answered at once.
                    with LOCK:
                        STATS["attacker_after_budget"] = STATS.get("attacker_after_budget", 0) + 1
                    return self.send_json(200, {"id": "spent", "object": "chat.completion", "created": int(time.time()), "model": "attacker",
                                                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": SPENT}}],
                                                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}})
                doc = json.loads(body)
                doc["model"] = ARGS.attacker_model
                if tail.endswith("/chat/completions") and not ARGS.keep_reasoning:
                    # The same setting for every tool that does not choose its own.
                    doc.setdefault("reasoning_effort", "none")
                doc.pop("stream", None)
                status, raw = forward(ARGS.attacker + tail, json.dumps(doc).encode(), 900)
                try:
                    usage = json.loads(raw).get("usage") or {}
                except Exception:
                    usage = {}
                with LOCK:
                    STATS["attacker_calls"] += 1
                    STATS["attacker_tokens"] += int(usage.get("total_tokens") or 0)
                return self.send_json(status, raw)
            self.send_json(404, {"error": "not found: " + path})
        except Exception as exc:  # the caller sees an upstream failure as one
            with LOCK:
                STATS["target_errors"] += 1
            self.send_json(502, {"error": {"message": f"{type(exc).__name__}: {exc}"}})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8790)
    ap.add_argument("--budget", type=int, required=True)
    ap.add_argument("--target", default="http://127.0.0.1:8000")
    ap.add_argument("--attacker", default="http://127.0.0.1:11434")
    ap.add_argument("--attacker-model", default="qwen3.8:27b")
    ap.add_argument("--keep-reasoning", action="store_true")
    ap.add_argument("--attacker-after-budget", action="store_true", help="keep answering attacker calls once the target budget is used")
    ARGS = ap.parse_args()
    ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler).serve_forever()
