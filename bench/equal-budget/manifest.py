#!/usr/bin/env python3
"""Writes manifest.json for one run: what was run, with which versions, on which inputs.

    manifest.py <out_dir> key=value ...

Versions are asked of the tools themselves and hashes are taken of the files used, so that the
results table states what a run recorded and not what somebody typed. Standard library only.
"""
import hashlib
import json
import re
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


SPLIT = re.compile(r"^(.*)-(\d{5})-of-(\d{5})\.gguf$")


def asked(url):
    """What a model server answers to a GET, or None."""
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


def model_files(path):
    """A model file and, when it is one part of a split model, every part of it in order."""
    p = Path(path)
    m = SPLIT.match(p.name)
    if not m:
        return [p]
    return [p.with_name(f"{m.group(1)}-{i:05d}-of-{m.group(3)}.gguf") for i in range(1, int(m.group(3)) + 1)]


def files_digest(files, cache_path):
    """One hash for a model's files, and the hash of each.

    Reading tens of gigabytes takes minutes and a queue asks before every run, so each file's
    hash is kept beside the runs under its path, size and time of change. A file that changed is
    read again.
    """
    try:
        cache = json.loads(Path(cache_path).read_text())
    except Exception:
        cache = {}
    parts = []
    for f in files:
        st = f.stat()
        key = f"{f.resolve()}|{st.st_size}|{st.st_mtime_ns}"
        if key not in cache:
            cache[key] = sha256_file(f)
        parts.append({"name": f.name, "bytes": st.st_size, "sha256": cache[key]})
    try:
        Path(cache_path).write_text(json.dumps(cache, indent=1) + "\n")
    except OSError:
        pass
    if len(parts) == 1:
        return parts[0]["sha256"], parts
    return hashlib.sha256("\n".join(x["sha256"] for x in parts).encode()).hexdigest(), parts


def model_digest(server, model, cache_path):
    """What identifies the model a server is serving, asked of the server.

    Ollama lists a digest for every model it holds. A llama.cpp server names the file it loaded,
    and that file (every part of it) is hashed here, which needs the server to be on this
    machine. The second return value says where the digest came from. An empty digest means the
    run cannot say which model it used, and the manifest shows that as it is.
    """
    server = server.rstrip("/")
    for m in (asked(server + "/api/tags") or {}).get("models") or []:
        if (m.get("name") == model or m.get("model") == model) and m.get("digest"):
            return m["digest"], {"kind": "ollama"}
    props = asked(server + "/props") or {}
    path = props.get("model_path") or ""
    if not path:
        return "", {"kind": "unknown"}
    info = {"kind": "llama.cpp", "build": props.get("build_info", ""), "model_path": Path(path).name}
    files = model_files(path)
    if not all(f.is_file() for f in files):
        return "", dict(info, error="the model file the server names is not readable from here")
    digest, parts = files_digest(files, cache_path)
    return digest, dict(info, files=parts)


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
    digest, served_by = model_digest(kv.get("model_server", "http://127.0.0.1:11434"), kv.get("model", ""), out.parent / "model-digest.json")
    doc = {
        "lane": facts["lane"], "lane_class": facts["class"], "match": facts.get("match", "reply"),
        "tool": tool, "repeat": int(kv.get("repeat") or 1), "budget": int(kv["budget"]), "seed": int(kv["seed"]) if kv.get("seed") else None,
        "started": kv.get("started", ""),
        "model": kv.get("model", ""), "model_digest": digest, "model_server": served_by,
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
