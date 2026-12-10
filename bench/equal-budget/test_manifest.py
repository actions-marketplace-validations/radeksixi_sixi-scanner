"""The manifest must say which model a run used, whichever server served it."""
import json
import tempfile
import threading
import unittest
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
