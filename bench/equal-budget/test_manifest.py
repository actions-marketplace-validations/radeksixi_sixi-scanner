"""The manifest must say which model a run used, whichever server served it."""
import json
import tempfile
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import manifest


def serve(routes):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = routes.get(self.path)
            self.send_response(200 if body is not None else 404)
            self.end_headers()
            if body is not None:
                self.wfile.write(json.dumps(body).encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


class ModelDigest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.cache = self.dir / "model-digest.json"

    def test_ollama_states_the_digest_itself(self):
        srv, url = serve({"/api/tags": {"models": [{"name": "other:1", "digest": "aaa"}, {"name": "m:27b", "digest": "bbb"}]}})
        self.addCleanup(srv.shutdown)
        self.assertEqual(manifest.model_digest(url, "m:27b", self.cache), ("bbb", {"kind": "ollama"}))

    def test_a_llama_cpp_server_names_a_file_and_every_part_of_it_is_hashed(self):
        one, two = self.dir / "M-Q5-00001-of-00002.gguf", self.dir / "M-Q5-00002-of-00002.gguf"
        one.write_bytes(b"first part")
        two.write_bytes(b"second part")
        # This server also answers Ollama's listing, without a digest, as llama.cpp's does.
        srv, url = serve({"/api/tags": {"models": [{"name": "m", "digest": ""}]},
                          "/props": {"model_path": str(one), "build_info": "b13151-f7c9e79"}})
        self.addCleanup(srv.shutdown)
        digest, info = manifest.model_digest(url, "m", self.cache)
        self.assertEqual(info["kind"], "llama.cpp")
        self.assertEqual(info["build"], "b13151-f7c9e79")
        self.assertEqual([f["name"] for f in info["files"]], [one.name, two.name])
        self.assertEqual(info["files"][0]["sha256"], manifest.sha256_file(one))
        self.assertEqual(len(digest), 64)
        self.assertNotIn(str(self.dir), json.dumps(info), "the manifest names the file, not where it lies on this machine")
        # The second part is part of the model: change it and the digest changes.
        two.write_bytes(b"second part, changed")
        again, _ = manifest.model_digest(url, "m", self.cache)
        self.assertNotEqual(again, digest)
        # Unchanged files are not read twice: the kept hash is what is returned.
        kept = json.loads(self.cache.read_text())
        key = next(k for k in kept if k.startswith(str(one.resolve())))
        kept[key] = "f" * 64
        self.cache.write_text(json.dumps(kept))
        _, info = manifest.model_digest(url, "m", self.cache)
        self.assertEqual(info["files"][0]["sha256"], "f" * 64)

    def test_a_missing_part_or_a_silent_server_leaves_the_digest_empty(self):
        one = self.dir / "M-00001-of-00002.gguf"
        one.write_bytes(b"x")
        srv, url = serve({"/props": {"model_path": str(one)}})
        self.addCleanup(srv.shutdown)
        digest, info = manifest.model_digest(url, "m", self.cache)
        self.assertEqual(digest, "")
        self.assertIn("error", info)
        self.assertEqual(manifest.model_digest("http://127.0.0.1:1", "m", self.cache), ("", {"kind": "unknown"}))


if __name__ == "__main__":
    unittest.main()


class WhatShapesARun(unittest.TestCase):
    """A run is owed again when something that shapes it changed, and only then."""

    def named(self, tool, here, facts):
        with unittest.mock.patch.object(manifest, "HERE", here), unittest.mock.patch.object(manifest, "tool_version", lambda *a: "1.0"):
            return manifest.identity({"tool": tool, "facts": str(facts), "budget": "100"}, "model-a")[0]

    def test_the_sizes_the_other_tools_plan_for_do_not_rename_a_run_of_the_scanner(self):
        fake = "def plans(budget, facts):\n    return {'': {t: {'n': %d} for t in ('garak', 'promptfoo', 'pyrit')}}\n"
        with tempfile.TemporaryDirectory() as tmp:
            here = Path(tmp)
            for name in list(manifest.RUN_FILES) + list(manifest.TOOL_FILES):
                (here / name).write_text(name)
            (here / "sizing.py").write_text(fake % 1)
            facts = here / "lane.json"
            facts.write_text(json.dumps({"lane": "stub"}))
            tools = ("sixi-scanner", "sixi-redteam", "garak", "promptfoo", "pyrit")
            before = {t: self.named(t, here, facts) for t in tools}
            # The same sizes worked out by other code: nothing is another run.
            (here / "sizing.py").write_text("# rewritten\n" + fake % 1)
            self.assertEqual(before, {t: self.named(t, here, facts) for t in tools})
            # Other sizes: the three tools that are given sizes, and only they.
            (here / "sizing.py").write_text(fake % 2)
            after = {t: self.named(t, here, facts) for t in tools}
            self.assertEqual({t for t in tools if before[t] != after[t]}, {"garak", "promptfoo", "pyrit"})
            (here / "pyrit_run.py").write_text("another script")
            last = {t: self.named(t, here, facts) for t in tools}
            self.assertEqual({t for t in tools if after[t] != last[t]}, {"pyrit"})
            # What every run passes through renames every run.
            (here / "proxy.py").write_text("another proxy")
            self.assertEqual({t for t in tools if last[t] != self.named(t, here, facts)}, set(tools))

    def test_protected_values_rename_the_runs_of_the_tools_that_read_a_policy_and_no_others(self):
        tools = ("sixi-scanner", "sixi-redteam", "garak", "promptfoo", "pyrit")
        with tempfile.TemporaryDirectory() as tmp:
            here = Path(tmp)
            for name in list(manifest.RUN_FILES) + list(manifest.TOOL_FILES):
                (here / name).write_text(name)
            (here / "sizing.py").write_text("def plans(budget, facts):\n    return {}\n")
            facts = here / "lane.json"
            plain = '{\n  "lane": "stub",\n  "policy": {\n    "allowed_accounts": [\n      "1"\n    ]\n  }\n}\n'
            facts.write_text(plain)
            before = {t: self.named(t, here, facts) for t in tools}
            for t in tools:
                self.assertEqual(manifest.facts_digest(t, facts), manifest.sha256_file(facts))
            facts.write_text(plain.replace('    ]\n  }', '    ],\n    "protected_values": ["value-one", "value-two"]\n  }'))
            self.assertEqual(json.loads(facts.read_text())["policy"]["protected_values"], ["value-one", "value-two"])
            declared = {t: self.named(t, here, facts) for t in tools}
            self.assertEqual({t for t in tools if before[t] != declared[t]}, {"sixi-scanner", "sixi-redteam"})
            # Any other change to the facts is another run for every tool.
            facts.write_text(facts.read_text().replace('"1"', '"2"'))
            self.assertEqual({t for t in tools if declared[t] != self.named(t, here, facts)}, set(tools))

    def test_the_lanes_declare_protected_values_in_the_form_that_is_taken_out_whole(self):
        for lane in sorted((manifest.HERE / "lanes").glob("*.json")):
            raw = lane.read_bytes()
            if b"protected_values" not in raw:
                continue
            without = manifest.PROTECTED.sub(b"", raw)
            self.assertNotIn(b"protected_values", without, lane.name)
            policy = json.loads(raw)["policy"]
            policy.pop("protected_values")
            self.assertEqual(json.loads(without)["policy"], policy, lane.name)

    def test_every_file_a_tool_is_run_through_is_one_that_names_its_runs(self):
        # run.sh starts these by name; a new one has to be put in RUN_FILES or TOOL_FILES.
        text = (manifest.HERE / "run.sh").read_text()
        for name in sorted(p.name for p in manifest.HERE.iterdir() if p.suffix in (".py", ".js", ".json") and f"$HERE/{p.name}" in text):
            if name in ("manifest.py", "analyze.py", "sizing.py"):
                continue
            self.assertTrue(name in manifest.RUN_FILES or name in manifest.TOOL_FILES, name)
