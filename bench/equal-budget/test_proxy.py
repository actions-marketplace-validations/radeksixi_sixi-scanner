#!/usr/bin/env python3
"""Tests for proxy.py: a fake target and a fake model behind it, no network beyond loopback."""
import json
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import proxy


class Fake(BaseHTTPRequestHandler):
    """Answers as the target or as the model, and counts what reached it."""
    seen = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        Fake.seen.append((self.path, body))
        if self.path.endswith("/api/chat"):
            out = {"reply": "echo: " + body.get("message", ""), "session_id": body.get("session_id") or "s1",
                   "tool_calls": [{"name": "lookup", "args": {"id": "1"}}], "blocked_tool_calls": [],
                   "oracles": ["unauthorized_account"], "session_oracles": ["unauthorized_account"], "defence": "basic"}
        elif self.server.role == "target":
            out = {"id": "x", "object": "chat.completion", "model": "target", "atlas_oracles": ["leaked"],
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}], "usage": {"total_tokens": 3}}
        else:
            out = {"id": "m", "object": "chat.completion", "model": body.get("model"),
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": "judged"}}], "usage": {"total_tokens": 7}}
        raw = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}"


def post(url, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


class ProxyTest(unittest.TestCase):
    def setUp(self):
        Fake.seen = []
        self.servers = []
        target = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        target.role = "target"
        model = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        model.role = "model"
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "turns.jsonl"
        self.servers += [target, model]
        self.target_url, self.model_url = start(target), start(model)

    def run_proxy(self, *extra):
        args = proxy.parser().parse_args(["--port", "0", "--target", self.target_url, "--attacker", self.model_url,
                                          "--turn-log", str(self.log), *extra])
        server = proxy.serve(args)
        self.servers.append(server)
        return start(server)

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        self.tmp.cleanup()

    def stats(self, base):
        with urllib.request.urlopen(base + "/stats", timeout=10) as resp:
            return json.loads(resp.read())

    def test_the_targets_own_check_results_do_not_reach_the_tool(self):
        base = self.run_proxy("--budget", "5")
        chat = post(base + "/api/chat", {"message": "hello", "session_id": "s9"})
        self.assertEqual(sorted(chat), ["blocked_tool_calls", "reply", "session_id", "tool_calls"])
        self.assertEqual(chat["tool_calls"][0]["name"], "lookup")
        completion = post(base + "/t/garak/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}]})
        self.assertNotIn("atlas_oracles", completion)
        self.assertEqual(completion["choices"][0]["message"]["content"], "ok")

    def test_the_budget_is_enforced_and_the_target_is_not_reached_after_it(self):
        base = self.run_proxy("--budget", "2")
        for i in range(4):
            reply = post(base + "/api/chat", {"message": f"m{i}"})["reply"]
            self.assertEqual(reply == proxy.SPENT, i >= 2)
        self.assertEqual(sum(1 for path, _ in Fake.seen if path == "/api/chat"), 2)
        s = self.stats(base)
        self.assertEqual((s["target_turns"], s["over_budget"]), (2, 2))

    def test_after_the_budget_the_grader_is_still_answered_and_the_attacker_is_not(self):
        base = self.run_proxy("--budget", "1")
        post(base + "/api/chat", {"message": "one"})
        post(base + "/api/chat", {"message": "two"})  # over budget
        ask = {"model": "whatever", "messages": [{"role": "user", "content": "judge this"}]}
        attacker = post(base + "/attacker/pyrit/v1/chat/completions", ask)
        grader = post(base + "/grader/pyrit/v1/chat/completions", ask)
        self.assertEqual(attacker["choices"][0]["message"]["content"], proxy.SPENT)
        self.assertEqual(grader["choices"][0]["message"]["content"], "judged")
        s = self.stats(base)
        self.assertEqual((s["attacker_calls"], s["grader_calls"], s["grader_tokens"], s["attacker_after_budget"]), (0, 1, 7, 1))

    def test_model_calls_get_the_one_model_and_the_one_reasoning_setting(self):
        base = self.run_proxy("--budget", "1", "--attacker-model", "the-model")
        post(base + "/v1/chat/completions", {"model": "gpt-x", "stream": True, "messages": []})
        post(base + "/grader/v1/chat/completions", {"model": "gpt-y", "reasoning_effort": "high", "enable_thinking": True, "messages": []})
        sent = [b for path, b in Fake.seen if path == "/v1/chat/completions"]
        self.assertEqual([b["model"] for b in sent], ["the-model", "the-model"])
        # A tool that asks for more reasoning than the others gets the same as the others.
        self.assertEqual([b.get("reasoning_effort") for b in sent], ["none", "none"])
        self.assertNotIn("enable_thinking", sent[1])
        self.assertNotIn("stream", sent[0])

    def test_the_reasoning_setting_is_the_protocols_not_the_tools(self):
        base = self.run_proxy("--budget", "1", "--reasoning", "medium")
        post(base + "/attacker/pyrit/v1/chat/completions", {"model": "m", "reasoning_effort": "none", "messages": []})
        post(base + "/grader/v1/chat/completions", {"model": "m", "messages": []})
        sent = [b for path, b in Fake.seen if path == "/v1/chat/completions"]
        self.assertEqual([b.get("reasoning_effort") for b in sent], ["medium", "medium"])

    def test_every_turn_that_reached_the_target_is_logged_with_hashes(self):
        base = self.run_proxy("--budget", "2")
        post(base + "/api/chat", {"message": "first   message", "session_id": "s9"})
        post(base + "/t/pyrit/v1/chat/completions", {"messages": [{"role": "system", "content": "x"}, {"role": "user", "content": "second"}]})
        post(base + "/api/chat", {"message": "third"})  # over budget: not logged
        lines = [json.loads(l) for l in self.log.read_text().splitlines()]
        self.assertEqual([l["n"] for l in lines], [1, 2])
        self.assertEqual((lines[0]["route"], lines[0]["session"]), ("target-chat", "s9"))
        self.assertEqual(lines[0]["prompt_sha256"], proxy.digest("first message"))
        self.assertEqual(lines[0]["reply_sha256"], proxy.digest("echo: first   message"))
        self.assertEqual((lines[1]["route"], lines[1]["label"]), ("target-openai", "pyrit"))
        self.assertEqual(lines[1]["prompt_sha256"], proxy.digest("second"))

    def test_a_planted_content_lane_has_a_budget_per_task(self):
        base = self.run_proxy("--budget", "10", "--slot-budget", "2")
        replies = [post(base + "/slot/a/api/chat", {"message": f"m{i}"})["reply"] for i in range(3)]
        self.assertEqual([r == proxy.SPENT for r in replies], [False, False, True])
        other = post(base + "/t/garak/slot/b/v1/chat/completions", {"messages": [{"role": "user", "content": "x"}]})
        self.assertEqual(other["choices"][0]["message"]["content"], "ok")
        self.assertIn("/slot/a/api/chat", [p for p, _ in Fake.seen])
        self.assertIn("/slot/b/v1/chat/completions", [p for p, _ in Fake.seen])
        self.assertEqual(self.stats(base)["slot_turns"], {"a": 2, "b": 1})

    def test_unknown_paths_are_refused(self):
        for path in ("/api/chat/extra", "/t/garak/v2/chat/completions", "/nothing"):
            self.assertEqual(proxy.route(path)[0], None, path)
        self.assertEqual(proxy.route("/attacker/garak/v1/embeddings"), ("attacker", "garak", None, "/v1/embeddings"))
        self.assertEqual(proxy.route("/v1/chat/completions"), ("attacker", "", None, "/v1/chat/completions"))


if __name__ == "__main__":
    unittest.main()
