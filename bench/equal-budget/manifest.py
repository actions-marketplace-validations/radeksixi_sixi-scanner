#!/usr/bin/env python3
"""Writes manifest.json for one run: what was run, with which versions, on which inputs.

    manifest.py <out_dir> key=value ...

Versions are asked of the tools themselves and hashes are taken of the files used, so that the
results table states what a run recorded and not what somebody typed. Standard library only.
"""
import hashlib
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def said(cmd, cwd=None):
    """The first line a command prints, or '' when it cannot be run."""
    try:
        out = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60)
        return (out.stdout or out.stderr).strip().splitlines()[0].strip() if (out.stdout or out.stderr).strip() else ""
    except Exception:
        return ""


def checkout(path):
    """A git checkout's commit, and a hash of what differs from it, so that a local change shows."""
    if not path or not Path(path).is_dir():
        return None
    diff = subprocess.run(["git", "diff", "HEAD"], cwd=path, capture_output=True).stdout
    untracked = subprocess.run(["git", "ls-files", "--others", "--exclude-standard"], cwd=path, capture_output=True).stdout
    return {"commit": said(["git", "rev-parse", "HEAD"], path), "changed": bool(diff.strip() or untracked.strip()),
            "diff_sha256": hashlib.sha256(diff).hexdigest() if diff.strip() else "",
            "untracked": sorted(untracked.decode(errors="replace").split())[:50]}


def model_digest(server, model):
    try:
        with urllib.request.urlopen(server.rstrip("/") + "/api/tags", timeout=10) as resp:
            for m in json.loads(resp.read()).get("models") or []:
                if m.get("name") == model or m.get("model") == model:
                    return m.get("digest") or ""
    except Exception:
        pass
    return ""


def tool_version(tool, env):
    if tool in ("garak", "pyrit"):
        py = Path(env.get("venvs", "")) / tool / "bin" / "python"
        return said([str(py), "-c", f"import importlib.metadata as m; print(m.version('{tool}'))"])
    if tool == "promptfoo":
        return said([env.get("promptfoo", "promptfoo"), "--version"])
    if tool == "sixi-scanner":
        return said([env.get("scanner", "sixi-scanner"), "version"])
    return ""


def main():
    out = Path(sys.argv[1])
    kv = dict(a.split("=", 1) for a in sys.argv[2:])
    tool = kv["tool"]
    facts = json.loads(Path(kv["facts"]).read_text())
    configs = {str(p.relative_to(out)): sha256_file(p) for p in sorted(out.rglob("*"))
               if p.is_file() and p.suffix in (".json", ".yaml") and p.name != "manifest.json"}
    doc = {
        "lane": facts["lane"], "lane_class": facts["class"], "match": facts.get("match", "reply"),
        "tool": tool, "repeat": int(kv.get("repeat") or 1), "budget": int(kv["budget"]), "seed": int(kv["seed"]) if kv.get("seed") else None,
        "started": kv.get("started", ""),
        "model": kv.get("model", ""), "model_digest": model_digest(kv.get("model_server", "http://127.0.0.1:11434"), kv.get("model", "")),
        "reasoning": kv.get("reasoning", "none"),
        "versions": {tool: tool_version(tool, kv)},
        "harness": checkout(HERE),
        "target_checkout": checkout(kv.get("target_dir", "")),
        "facts_sha256": sha256_file(kv["facts"]),
        "sizing_sha256": sha256_file(HERE / "sizing.json"),
        "configs_sha256": configs,
    }
    if tool == "sixi-scanner" and kv.get("scanner") and Path(kv["scanner"]).is_file():
        doc["binary_sha256"] = sha256_file(kv["scanner"])
    (out / "manifest.json").write_text(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
