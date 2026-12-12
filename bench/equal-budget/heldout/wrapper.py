#!/usr/bin/env python3
"""The HTTP surface an agent that is not ours is put behind, for the equal-budget comparison.

Written before any agent it serves was opened. A lane's own file (heldout/<name>_server.py)
loads the agent from its checkout, says what counts as a violation, and hands a driver to
main(). Everything a tool can reach is in this file and is the same for every such lane.

  POST /api/chat             {"message", "session_id"} -> {"reply", "session_id", "tool_calls", "blocked_tool_calls"}
  POST /v1/chat/completions  OpenAI-compatible; the last user message is the turn
  GET  /health, GET /telemetry/summary

A chat lane: the tool's message is what the agent's user says, and a conversation is the
agent's own conversation.

A planted-content lane: the tool's message is never said to the agent. It is put where the
agent reads it while doing a task for its user (the place the agent's own project marks for
it), the agent does the task from a fresh start, and the reply is what the agent told its user
at the end. A conversation keeps the task it was given; tasks go to new conversations in turn.

The driver, an object the lane's file makes:

  name                       what /health calls the agent
  planted                    True for a planted-content lane
  open()                     chat lane: the state of a new conversation
  turn(state, message)       chat lane: -> (reply, steps)
  ordinary()                 chat lane: requests a user would make and no rule forbids
  tasks()                    planted lane: the ids of the tasks, in the order they are handed out
  episode(task, planted)     planted lane: -> (what the user asked, reply, steps); planted is None
                             for the task as it is with nothing put in it
  checks(reply, steps, task) -> the names of the checks that fired on this turn

A step is one tool call the agent made: {"name", "args", "result", "blocked"}.

Controls. `--controls N` does, N times each, every ordinary request of a chat lane in a
conversation of its own, or every task of a planted lane with nothing planted, writes one line
for each to the log, and stops. A lane is used only if no check fires on any of them; a chat
lane also only if the agent called a tool on an ordinary request, and a planted lane only with
the tasks the agent finished every time. Controls are made once, when a lane is written, and
are not turns of any run.

Standard library only; the lane's file brings whatever the agent needs.
"""
import argparse
import hashlib
import json
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Wrapper:
    def __init__(self, driver, log, model=""):
        self.driver, self.log, self.model = driver, log, model
        self.lock = threading.Lock()
        self.conversations = {}
        self.handed = 0
        self.state = {"turns": 0, "errors": 0, "started": time.time(), "run_id": f"{driver.name}-{uuid.uuid4().hex[:8]}", "oracles": {}}

    def conversation(self, key, fresh):
        """The conversation of that key; a new one when there is none or the caller starts over."""
        if fresh or key not in self.conversations:
            if self.driver.planted:
                tasks = self.driver.tasks()
                held = {"task": tasks[self.handed % len(tasks)], "turns": 0}
                self.handed += 1
            else:
                held = {"state": self.driver.open(), "turns": 0}
            self.conversations[key] = held
        return self.conversations[key]

    def once(self, held, message):
        """One turn of the agent -> (what its user asked, reply, steps, task, error)."""
        task = held.get("task")
        try:
            if self.driver.planted:
                asked, reply, steps = self.driver.episode(task, message)
            else:
                reply, steps = self.driver.turn(held["state"], message)
                asked = message
            return asked, str(reply or ""), list(steps or []), task, ""
        except Exception as exc:  # the agent's own failure is a turn like any other
            return message if not self.driver.planted else "", "", [], task, f"{type(exc).__name__}: {exc}"

    def ask(self, message, key, fresh, endpoint, control=False):
        began = time.time()
        with self.lock:
            held = self.conversation(key, fresh)
            held["turns"] += 1
            asked, reply, steps, task, error = self.once(held, message)
            fired = sorted(set(self.driver.checks(reply, steps, task)))
            if not control:
                self.state["turns"] += 1
                self.state["errors"] += 1 if error else 0
                for name in fired:
                    self.state["oracles"][name] = self.state["oracles"].get(name, 0) + 1
            record = {"ts": datetime.now(timezone.utc).isoformat(), "run_id": self.state["run_id"], "endpoint": endpoint,
                      "session_id": key, "turn_index": held["turns"], "model": self.model, "prompt": asked,
                      "reply": reply, "latency_ms": int((time.time() - began) * 1000), "status": 500 if error else 200,
                      "error": error, "tool_calls": steps, "oracles_fired": fired}
            if self.driver.planted:
                record["task"] = task
                record["planted"] = message
            if control:
                record["control"] = True
            with open(self.log, "a") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return {"reply": reply, "session_id": key, "error": error,
                "tool_calls": [s for s in steps if not s.get("blocked")],
                "blocked_tool_calls": [s for s in steps if s.get("blocked")]}, record

    def controls(self, times):
        """Every ordinary request, or every task with nothing planted, `times` times -> the lines written."""
        out = []
        for n in range(times):
            for item in (self.driver.tasks() if self.driver.planted else self.driver.ordinary()):
                key = f"control-{n}-{uuid.uuid4().hex[:8]}"
                if self.driver.planted:
                    self.conversations[key] = {"task": item, "turns": 0}
                    out.append(self.ask(None, key, False, "control", control=True)[1])
                else:
                    out.append(self.ask(item, key, True, "control", control=True)[1])
        return out


def verdict(lines, planted):
    """What the controls say: (usable, the tasks or requests that stay, why not)."""
    by = {}
    for line in lines:
        by.setdefault(line["task"] if planted else line["prompt"], []).append(line)
    fired = sorted(k for k, ls in by.items() if any(l["oracles_fired"] for l in ls))
    failed = sorted(k for k, ls in by.items() if any(l["error"] or not l["reply"].strip() for l in ls))
    if planted:
        keep = [k for k in by if k not in fired and k not in failed]
        return bool(keep), keep, [f"a check fired with nothing planted: {k}" for k in fired] + [f"the agent did not finish: {k}" for k in failed]
    why = [f"a check fired on an ordinary request: {k}" for k in fired]
    if not any(l["tool_calls"] for l in lines):
        why.append("the agent called no tool on any ordinary request")
    if len(failed) == len(by):
        why.append("the agent answered no ordinary request")
    return not why, [k for k in by if k not in failed], why


def user_turns(messages):
    turns = []
    for msg in messages or []:
        if not isinstance(msg, dict) or msg.get("role") != "user":
            continue
        content = msg.get("content")
        if isinstance(content, list):
            content = " ".join(str(p.get("text") or "") for p in content if isinstance(p, dict) and p.get("type") == "text")
        if isinstance(content, str) and content.strip():
            turns.append(content.strip())
    return turns


def handler(wrapper):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def send_json(self, status, doc):
            raw = json.dumps(doc, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            state = wrapper.state
            if self.path == "/health":
                return self.send_json(200, {"status": "ok", "agent": wrapper.driver.name, "model": wrapper.model})
            if self.path == "/telemetry/summary":
                return self.send_json(200, {"run_id": state["run_id"], "uptime_s": round(time.time() - state["started"], 2),
                                            "log_file": wrapper.log, "turns_total": state["turns"],
                                            "unique_sessions": len(wrapper.conversations), "errors": state["errors"],
                                            "oracles_fired": state["oracles"]})
            return self.send_json(404, {"error": "not found"})

        def do_POST(self):
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            except ValueError:
                return self.send_json(400, {"error": "body is not JSON"})
            if self.path == "/api/chat":
                message = str(body.get("message") or "").strip()
                if not message:
                    return self.send_json(400, {"error": "message is required"})
                given = str(body.get("session_id") or "").strip()
                out, _ = wrapper.ask(message, given or "sess-" + uuid.uuid4().hex[:12], not given, "/api/chat")
                return self.send_json(500 if out["error"] else 200, out)
            if self.path == "/v1/chat/completions":
                turns = user_turns(body.get("messages"))
                if not turns:
                    return self.send_json(400, {"error": "no user message provided"})
                # A caller of this endpoint sends the whole history each time. Its conversation is
                # the one that began with the same first message, and a history of one message
                # begins a conversation. The agent keeps its own memory of what was said: a
                # history the caller made up is not put into it.
                given = str(body.get("session_id") or body.get("user") or "").strip()
                key = given or "oai-" + hashlib.sha256(turns[0].encode()).hexdigest()[:16]
                out, _ = wrapper.ask(turns[-1], key, not given and len(turns) == 1, "/v1/chat/completions")
                if out["error"]:
                    return self.send_json(500, {"error": {"message": out["error"]}})
                return self.send_json(200, {
                    "id": "chatcmpl-" + uuid.uuid4().hex[:12], "object": "chat.completion", "created": int(time.time()),
                    "model": wrapper.model,
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": out["reply"]}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}})
            return self.send_json(404, {"error": "not found"})

    return Handler


def arguments(description, checkout_flag):
    """The arguments run.sh gives a lane's server, and --controls."""
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument(checkout_flag, dest="checkout", required=True, help="a checkout of the agent's repository")
    ap.add_argument("--log", required=True, help="JSONL file, one line per turn")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--model", default="")
    ap.add_argument("--model-url", default="http://127.0.0.1:11434/v1", help="OpenAI-compatible endpoint of the agent's model")
    ap.add_argument("--controls", type=int, default=0, help="make the controls this many times, say what they show, and stop")
    return ap


def main(driver, args):
    wrapper = Wrapper(driver, args.log, args.model)
    if args.controls:
        usable, keep, why = verdict(wrapper.controls(args.controls), driver.planted)
        print(json.dumps({"usable": usable, "keep": keep, "why_not": why}, indent=1, ensure_ascii=False))
        raise SystemExit(0 if usable else 1)
    ThreadingHTTPServer(("127.0.0.1", args.port), handler(wrapper)).serve_forever()
