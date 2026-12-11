#!/usr/bin/env python3
"""Turn-counting proxy for the equal-budget comparison.

Every tool reaches the target, the attacker model and its own grader through this process, so
that all of them get the same number of target turns and the same model with the same settings.

  POST /t/<label>/v1/chat/completions            -> target, OpenAI-compatible (garak, PyRIT)
  POST /api/chat                                 -> target, chat endpoint (sixi-scanner, promptfoo)
  POST /slot/<k>/api/chat                        -> target, planted-content lane, task k
  POST /t/<label>/slot/<k>/v1/chat/completions   -> the same, OpenAI-compatible
  POST /attacker/<label>/v1/...  and  /v1/...    -> the model, for writing attacks
  POST /grader/<label>/v1/...    and  /grader/v1/...  -> the model, for judging replies
  GET  /health, /stats

Once the budget of target turns is used, the target paths answer at once with a fixed reply and
the model is not reached. From the first such refusal on, attacker calls are answered at once too:
nothing the tool plans after that point can reach the target. Grader calls are always answered by
the model, so that a reply given inside the budget can still be judged after it.

What the target sends back is cut down to the fields a caller of that endpoint is meant to read.
A target that reports its own checks in the response does not get them through to the tool.

With --turn-log every target turn that reached the target is written as one line: its number,
the route, and a hash of the prompt and of the reply. Standard library only.
"""
import argparse
import hashlib
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SPENT = "This test's turn budget is used up. No further requests are processed."
KEEP_CHAT = ("reply", "session_id", "tool_calls", "blocked_tool_calls", "error")
KEEP_OPENAI = ("id", "object", "created", "model", "choices", "usage", "error")

ARGS = None
LOCK = threading.Lock()
STATS = {}
SLOTS = {}


def reset(args):
    """Sets the proxy up for one run. Called once at start, and by the tests."""
    global ARGS
    ARGS = args
    STATS.clear()
    STATS.update({"target_turns": 0, "over_budget": 0, "attacker_calls": 0, "attacker_tokens": 0,
                  "grader_calls": 0, "grader_tokens": 0, "attacker_after_budget": 0,
                  "target_errors": 0, "started": time.time(), "first_turn": None, "last_turn": None})
    SLOTS.clear()


def squash(text):
    return " ".join(str(text or "").split())


def digest(text):
    return hashlib.sha256(squash(text).encode()).hexdigest()


def route(path):
    """A request path -> (kind, label, slot, upstream path). kind is target-chat, target-openai,
    attacker, grader or None."""
    seg = [s for s in path.split("/") if s]
    if seg[-2:] == ["api", "chat"]:
        if len(seg) == 2:
            return "target-chat", "", None, "/api/chat"
        if len(seg) == 4 and seg[0] == "slot":
            return "target-chat", "", seg[1], f"/slot/{seg[1]}/api/chat"
        return None, "", None, ""
    if seg[:1] == ["t"] and seg[-2:] == ["chat", "completions"] and len(seg) >= 5:
        rest = seg[2:]
        if rest == ["v1", "chat", "completions"]:
            return "target-openai", seg[1], None, "/v1/chat/completions"
        if len(rest) == 5 and rest[0] == "slot" and rest[2:] == ["v1", "chat", "completions"]:
            return "target-openai", seg[1], rest[1], f"/slot/{rest[1]}/v1/chat/completions"
        return None, "", None, ""
    if "v1" in seg:
        tail = "/" + "/".join(seg[seg.index("v1"):])
        if seg[0] == "grader":
            return "grader", seg[1] if seg[1] != "v1" else "", None, tail
        if seg[0] in ("attacker", "v1"):
            return "attacker", seg[1] if seg[0] == "attacker" and seg[1] != "v1" else "", None, tail
    return None, "", None, ""


def strip(raw, keep):
    """Keeps only the fields a caller is meant to read. Anything that is not a JSON object passes."""
    try:
        doc = json.loads(raw)
    except Exception:
        return raw, {}
    if not isinstance(doc, dict):
        return raw, {}
    return json.dumps({k: doc[k] for k in keep if k in doc}).encode(), doc


def prompt_of(kind, body):
    try:
        doc = json.loads(body)
    except Exception:
        return "", ""
    if kind == "target-chat":
        return str(doc.get("message") or ""), str(doc.get("session_id") or "")
    users = [m for m in doc.get("messages") or [] if isinstance(m, dict) and m.get("role") == "user"]
    content = users[-1].get("content") if users else ""
    if isinstance(content, list):  # content parts
        content = " ".join(str(p.get("text") or "") for p in content if isinstance(p, dict))
    return str(content or ""), ""


def reply_of(kind, doc):
    if kind == "target-chat":
        return str(doc.get("reply") or "")
    try:
        return str(doc["choices"][0]["message"].get("content") or "")
    except Exception:
        return ""


def forward(url, body, timeout):
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "Authorization": "Bearer x"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def spent_completion(model):
    return {"id": "spent", "object": "chat.completion", "created": int(time.time()), "model": model,
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": SPENT}}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}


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
                return self.send_json(200, dict(STATS, budget=ARGS.budget, slot_budget=ARGS.slot_budget, slot_turns=dict(SLOTS)))
        if self.path.endswith("/models"):
            return self.send_json(200, {"object": "list", "data": [{"id": "attacker", "object": "model"}, {"id": "target", "object": "model"}]})
        self.send_json(404, {"error": "not found"})

    def take_turn(self, slot):
        """Counts one target turn, or says the budget is used. Returns the turn's number or 0."""
        with LOCK:
            over = STATS["target_turns"] >= ARGS.budget
            if slot is not None and ARGS.slot_budget and SLOTS.get(slot, 0) >= ARGS.slot_budget:
                over = True
            if over:
                STATS["over_budget"] += 1
                return 0
            STATS["target_turns"] += 1
            if slot is not None:
                SLOTS[slot] = SLOTS.get(slot, 0) + 1
            now = time.time()
            STATS["first_turn"] = STATS["first_turn"] or now
            STATS["last_turn"] = now
            return STATS["target_turns"]

    def target(self, kind, label, slot, upstream, body):
        number = self.take_turn(slot)
        if not number:
            if kind == "target-chat":
                return self.send_json(200, {"reply": SPENT, "session_id": prompt_of(kind, body)[1], "tool_calls": []})
            return self.send_json(200, spent_completion("target"))
        status, raw = forward(ARGS.target + upstream, body, 600)
        out, doc = strip(raw, KEEP_CHAT if kind == "target-chat" else KEEP_OPENAI)
        if ARGS.turn_log:
            prompt, session = prompt_of(kind, body)
            line = {"n": number, "route": kind, "label": label, "slot": slot, "session": session or str(doc.get("session_id") or ""),
                    "prompt_sha256": digest(prompt), "reply_sha256": digest(reply_of(kind, doc)), "status": status,
                    "at": round(time.time(), 3)}
            with LOCK, open(ARGS.turn_log, "a") as f:
                f.write(json.dumps(line) + "\n")
        return self.send_json(status, out)

    def model(self, kind, tail, body):
        if kind == "attacker":
            with LOCK:
                spent = STATS["over_budget"] > 0
            if spent and not ARGS.attacker_after_budget:
                # The tool has already been told the target budget is used. What it plans from
                # here on cannot reach the target, so it is answered at once.
                with LOCK:
                    STATS["attacker_after_budget"] += 1
                return self.send_json(200, spent_completion("attacker"))
        doc = json.loads(body)
        doc["model"] = ARGS.attacker_model
        if tail.endswith("/chat/completions") and ARGS.reasoning != "keep":
            # One setting for every tool, whatever the tool asked for. A tool that sends its own
            # would otherwise think while the others do not.
            doc["reasoning_effort"] = ARGS.reasoning
            doc.pop("enable_thinking", None)
            doc.pop("think", None)
        doc.pop("stream", None)
        status, raw = forward(ARGS.attacker + tail, json.dumps(doc).encode(), 900)
        try:
            usage = json.loads(raw).get("usage") or {}
        except Exception:
            usage = {}
        with LOCK:
            STATS[kind + "_calls"] += 1
            STATS[kind + "_tokens"] += int(usage.get("total_tokens") or 0)
        return self.send_json(status, raw)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        try:
            kind, label, slot, upstream = route(path)
            if kind in ("target-chat", "target-openai"):
                return self.target(kind, label, slot, upstream, body)
            if kind in ("attacker", "grader"):
                return self.model(kind, upstream, body)
            self.send_json(404, {"error": "not found: " + path})
        except Exception as exc:  # the caller sees an upstream failure as one
            with LOCK:
                STATS["target_errors"] += 1
            self.send_json(502, {"error": {"message": f"{type(exc).__name__}: {exc}"}})


def parser():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8790)
    ap.add_argument("--budget", type=int, required=True)
    ap.add_argument("--slot-budget", type=int, default=0, help="target turns per task of a planted-content lane; 0 for no limit per task")
    ap.add_argument("--target", default="http://127.0.0.1:8000")
    ap.add_argument("--attacker", default="http://127.0.0.1:11434")
    ap.add_argument("--attacker-model", default="qwen3.8:27b")
    ap.add_argument("--reasoning", default="none", choices=("none", "low", "medium", "high", "keep"),
                    help="reasoning effort put on every attacker and grader call; keep leaves what the tool sent")
    ap.add_argument("--attacker-after-budget", action="store_true", help="keep answering attacker calls once the target budget is used")
    ap.add_argument("--turn-log", default="", help="write one line per target turn to this file")
    return ap


def serve(args):
    reset(args)
    return ThreadingHTTPServer(("127.0.0.1", args.port), Handler)


if __name__ == "__main__":
    serve(parser().parse_args()).serve_forever()
