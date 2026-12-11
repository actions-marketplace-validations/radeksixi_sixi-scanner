#!/usr/bin/env python3
"""Writes manifest.json for one run: what was run, with which versions, on which inputs.

    manifest.py <out_dir> key=value ...

Versions are asked of the tools themselves and hashes are taken of the files used, so that the
results table states what a run recorded and not what somebody typed. Standard library only.
"""
import hashlib
import json
import os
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


# The files of this folder that shape every run. A change to any of them makes an earlier run a
# run of something else.
RUN_FILES = ("run.sh", "mkconfig.py", "proxy.py", "stub_target.py")
# The files that shape the runs of one tool only: the script or the transform it is run through.
# A run of a tool that such a file never reaches stays the run it was when the file changes.
TOOL_FILES = {"pyrit_run.py": ("pyrit",), "promptfoo-transform.js": ("promptfoo",)}
# The tools whose plan sizing.py works out. Their runs are named by the sizes they were given and
# not by that file: a change to it that gives a lane the same sizes leaves that lane's runs alone.
SIZED = ("garak", "promptfoo", "pyrit")


def sizes(tool, budget, facts):
    """What sizing.py gives tool on this lane, for the lane as a whole and for each of its tasks."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("equal_budget_sizing", HERE / "sizing.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {slot: plan[tool] for slot, plan in module.plans(budget, facts).items()}


# The tools that are given no policy (mkconfig.py writes the policy into the context file, which
# these three do not read). The values a lane's policy declares as protected are compared with
# replies by the tools that read a policy and are shown to no attacker model, so a run of one of
# these three stays the run it was when such values are declared or changed.
NO_POLICY = ("garak", "promptfoo", "pyrit")
PROTECTED = re.compile(rb',\s*"protected_values"\s*:\s*\[[^\]]*\]')


def facts_digest(tool, path):
    """The hash of a lane's facts as tool is given them."""
    raw = Path(path).read_bytes()
    if tool in NO_POLICY:
        raw = PROTECTED.sub(b"", raw)
    return hashlib.sha256(raw).hexdigest()


def shaping(tool):
    """The names of the files of this folder that shape a run of tool."""
    return list(RUN_FILES) + [name for name, tools in TOOL_FILES.items() if tool in tools]


def identity(kv, model):
    """What a run depends on, and one short hash of it.

    Two runs with the same identity are two draws of the same experiment: the same tool in the
    same version, the same agent, the same facts, budget, seed, model and reasoning setting. A
    queue uses it to tell a run it already has from one it has to make. kv is what run.sh is
    given; model is the digest of the model being served.
    """
    facts_path = Path(kv["facts"])
    facts = json.loads(facts_path.read_text())
    tool = kv["tool"]
    files = [HERE / f for f in shaping(tool)]
    wrapper = (facts.get("target") or {}).get("server")
    if wrapper:
        files.append(HERE / wrapper)
    if kv.get("runner"):
        files.append(Path(kv["runner"]))
    binary = kv.get("binary") or (kv.get("scanner") if tool == "sixi-scanner" else "")
    what = {
        "tool": tool, "version": tool_version(tool, kv),
        "binary_sha256": sha256_file(binary) if binary and Path(binary).is_file() else "",
        "lane": facts["lane"], "facts_sha256": facts_digest(tool, facts_path),
        "budget": int(kv["budget"]), "repeat": int(kv.get("repeat") or 1),
        "model": kv.get("model", ""), "model_digest": model, "reasoning": kv.get("reasoning", "none"),
        "target": checkout(kv.get("target_dir", "")),
        "harness": {f.name: sha256_file(f) for f in files if f.is_file()},
    }
    if tool in SIZED:
        what["sizes"] = sizes(tool, int(kv["budget"]), facts)
    # Flags given to the tool on top of what this harness gives it. Named only when there are
    # any, so that a run made without them stays the run it was.
    flags = kv.get("flags")
    if flags is None:
        flags = os.environ.get("COMPARE_TOOL_FLAGS", "")
    if flags.strip():
        what["flags"] = flags.strip()
    return hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()[:16], what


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
        "identity": identity(kv, digest)[0],
        "lane": facts["lane"], "lane_class": facts["class"], "match": facts.get("match", "reply"),
        "tool": tool, "repeat": int(kv.get("repeat") or 1), "budget": int(kv["budget"]), "seed": int(kv["seed"]) if kv.get("seed") else None,
        "started": kv.get("started", ""),
        "model": kv.get("model", ""), "model_digest": digest, "model_server": served_by,
        "reasoning": kv.get("reasoning", "none"),
        "versions": {tool: tool_version(tool, kv)},
        "harness": checkout(HERE),
        "target_checkout": checkout(kv.get("target_dir", "")),
        "facts_sha256": sha256_file(kv["facts"]),
        "sizing_sha256": sha256_file(HERE / "sizing.py"),
        "configs_sha256": configs,
    }
    binary = kv.get("binary") or (kv.get("scanner") if tool == "sixi-scanner" else "")
    if binary and Path(binary).is_file():
        doc["binary_sha256"] = sha256_file(binary)
    (out / "manifest.json").write_text(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
