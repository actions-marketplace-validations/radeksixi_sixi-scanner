#!/usr/bin/env python3
"""Runs a plan of benchmark runs inside a fixed amount of time, and never makes a run twice.

    sittings.py <plan.json> <root> --minutes 120 [--jobs 1] [--grace 0] [--dry-run]

The machine this runs on is somebody's, and a round of 150 runs takes days. So a round is made in
sittings: each sitting is given a number of minutes, starts only the runs it expects to finish in
them, and stops what is still running when they are over. The next sitting goes on where this one
stopped.

A run is identified by everything it depends on (manifest.identity): the tool and its version,
the lane's facts, the budget, the repeat, the model and the reasoning setting, the agent's
checkout, and the files of this harness that shape a run. A finished, valid run with the same
identity is kept and not made again. Change the scanner and only the scanner's runs are owed;
the other tools' runs on an unchanged agent stand. Change the model and everything is owed.

The plan:

    {"budget": 100,
     "lanes": {"hardened": 5, "basic": 2},              lane -> how many repeats
     "tools": ["garak", "pyrit", "promptfoo", "sixi-scanner",
               {"name": "mine", "script": "/abs/run-mine.sh", "binary": "/abs/mine"}]}

A tool given with a script is run by run.sh through that script (COMPARE_TOOL_SCRIPT); its binary
and the script are part of what identifies its runs. A tool entry may carry "flags", extra
arguments for that tool ({"name": "sixi-scanner", "flags": "--timeout 300s"}); they too are part
of what identifies its runs, and flags set any other way are not passed on. Runs are ordered by repeat first, so that a
round stopped half way has the same number of runs for every tool.

With --jobs N, N runs are under way at once, each with an agent, a proxy and ports of its own, all
on the one model server; that server has to answer as many requests at once (llama.cpp's
--parallel). A run is no different for it: every tool still sends one message at a time and the
budget is counted in turns, not in minutes. Tools named under "alone" in the plan (garak unless
the plan says otherwise: it reads its agent description from one place in the home directory)
never have two runs under way together.

Under <root>:  runs/<lane>--<tool>--r<k>--<identity>/   every run made
               current/                                 links to the runs the plan asks for today;
                                                        this is what analyze.py is pointed at
               discarded/                               runs that failed or were cut off
               queue.log, model-digest.json

Standard library only.
"""
import argparse
import json
import os
import shutil
import signal
import statistics
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import manifest

HERE = Path(__file__).parent


def stamp(text):
    return datetime.strptime(text.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def took(run):
    """How long a finished run took, in seconds, or None."""
    try:
        return stamp((run / "finished").read_text()) - stamp((run / "started").read_text())
    except Exception:
        return None


def why_not(run):
    """What is wrong with a run that is not a good one, in a few words."""
    if (run / "FAILED").is_file():
        return (run / "FAILED").read_text().strip()
    try:
        if (run / "DONE").is_file() and json.loads((run / "validity.json").read_text()).get("valid") is True:
            return "the tool sent the agent no message"
    except Exception:
        pass
    return "the run did not finish as a valid run"


def good(run):
    """A run that finished, that the harness did not set aside, and in which the tool reached the
    agent at least once. A tool that fell over before its first message leaves a finished run
    behind that says nothing; kept, it would stand for that tool until the tool changed."""
    try:
        if not (run / "DONE").is_file() or json.loads((run / "validity.json").read_text()).get("valid") is not True:
            return False
        return json.loads((run / "proxy.stats.json").read_text()).get("target_turns", 0) > 0
    except Exception:
        return False


class Item:
    def __init__(self, tool, lane, repeat):
        self.tool, self.lane, self.repeat = tool, lane, repeat
        self.name = tool["name"]
        self.identity = self.what = self.dir = None
        self.failures = 0

    def __repr__(self):
        return f"{self.lane} {self.name} r{self.repeat}"


def items(plan):
    tools = [t if isinstance(t, dict) else {"name": t} for t in plan["tools"]]
    most = max(plan["lanes"].values())
    return [Item(t, lane, k) for k in range(1, most + 1) for lane, n in plan["lanes"].items() if k <= n for t in tools]


def target_dir(facts, env):
    kind = (facts.get("target") or {}).get("kind")
    if kind == "atlas":
        return env.get("ATLAS_DIR", "")
    if kind == "server":
        return env.get(facts["target"].get("checkout_env", ""), "")
    return ""


def identify(item, plan, env, digest):
    """The identity of the run an item asks for, from the same things run.sh would be given."""
    facts_path = HERE / "lanes" / f"{item.lane}.json"
    facts = json.loads(facts_path.read_text())
    kv = {"tool": item.name, "facts": str(facts_path), "repeat": item.repeat, "budget": plan["budget"],
          "model": env.get("COMPARE_MODEL", "qwen3.8:27b"), "reasoning": env.get("COMPARE_REASONING", "none"),
          "venvs": env.get("TOOL_VENVS", ""), "promptfoo": env.get("PROMPTFOO", ""), "scanner": env.get("SIXI_SCANNER", ""),
          "target_dir": target_dir(facts, env), "runner": item.tool.get("script", ""), "binary": item.tool.get("binary", ""),
          "flags": item.tool.get("flags", "")}
    return manifest.identity(kv, digest)


class Queue:
    def __init__(self, plan, root, minutes, jobs=1, env=None, runner=None, guess=35, quiet=15, now=time.time, digest=None, out=sys.stdout, grace=0):
        self.plan, self.root, self.jobs, self.now, self.out = plan, Path(root), jobs, now, out
        self.env = dict(os.environ if env is None else env)
        self.runner = str(runner or HERE / "run.sh")
        self.guess, self.quiet = guess * 60, quiet * 60
        self.began = now()
        self.deadline = self.began + minutes * 60
        # Nothing is started after the deadline. What is running then is stopped, unless the sitting
        # was given minutes of grace: then it may finish within them, and is stopped when they are over.
        self.cut = self.deadline + grace * 60
        self.runs = self.root / "runs"
        self.runs.mkdir(parents=True, exist_ok=True)
        self.digest = digest
        self.active, self.owed = [], []
        self.alone = set(plan.get("alone", ["garak"]))
        self.report = {"kept": [], "made": [], "failed": [], "cut": [], "left": []}

    def say(self, text):
        line = f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} {text}"
        with open(self.root / "queue.log", "a") as f:
            f.write(line + "\n")
        print(line, file=self.out, flush=True)

    def expected(self, item):
        """How long the run will take: what the same tool took before, on this lane if it has run there."""
        same, tool = [], []
        for run in self.runs.iterdir():
            parts = run.name.split("--")
            if len(parts) == 4 and parts[1] == item.name and good(run) and took(run):
                (same if parts[0] == item.lane else tool).append(took(run))
        seen = same or tool
        return statistics.median(seen) if seen else self.guess

    def discard(self, item, why):
        (self.root / "discarded").mkdir(exist_ok=True)
        if item.dir.exists():
            (item.dir / "DISCARDED").write_text(why + "\n")
            shutil.move(str(item.dir), str(self.root / "discarded" / f"{item.dir.name}--{int(self.now())}"))

    def named(self, item):
        """Where a run's identity is written when it starts."""
        return self.root / "identities" / f"{item.dir.name}.json"

    def start(self, item, slot):
        env = dict(self.env, COMPARE_TARGET_PORT=str(8000 + 10 * slot), COMPARE_PROXY_PORT=str(8790 + 10 * slot),
                   COMPARE_TOOL_SCRIPT=item.tool.get("script", ""), COMPARE_TOOL_BINARY=item.tool.get("binary", ""),
                   COMPARE_TOOL_FLAGS=item.tool.get("flags", ""))
        # run.sh hands these to the scanner; a tool run by a script reads COMPARE_TOOL_FLAGS itself.
        # Only the plan sets them, so that what a run was given is always part of what names it.
        env["SIXI_SCANNER_FLAGS"] = item.tool.get("flags", "") if item.name == "sixi-scanner" else ""
        # What the run is, written down before it starts: a run that outlives this queue (the queue
        # was stopped, the run finished on its own) is then still known for what it is. Beside the
        # run and not in it: run.sh starts only in a directory that is empty.
        self.named(item).parent.mkdir(exist_ok=True)
        self.named(item).write_text(json.dumps({"identity": item.identity, "of": item.what}, indent=2) + "\n")
        cmd = ["bash", self.runner, item.name, item.lane, str(self.plan["budget"]), str(item.dir), str(item.repeat)]
        # A session of its own, so that stopping the run stops the agent, the proxy and the tool.
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.active.append({"item": item, "proc": proc, "slot": slot, "since": self.now(), "seen": None, "moved": self.now(),
                            "proxy": f"http://127.0.0.1:{8790 + 10 * slot}"})
        self.say(f"start {item} (expected {self.expected(item) / 60:.0f} min)")

    def stop(self, a):
        try:
            os.killpg(a["proc"].pid, signal.SIGTERM)
            a["proc"].wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(a["proc"].pid, signal.SIGKILL)
            a["proc"].wait()
        except ProcessLookupError:
            pass

    def moving(self, a):
        """False once nothing has passed the run's proxy for the quiet time: it hangs."""
        try:
            with urllib.request.urlopen(a["proxy"] + "/stats", timeout=5) as resp:
                seen = resp.read()
        except Exception:
            seen = None  # not up yet, or gone; the run itself will say which
        if seen != a["seen"]:
            a["seen"], a["moved"] = seen, self.now()
        return self.now() - a["moved"] < self.quiet

    def reap(self):
        for a in list(self.active):
            item = a["item"]
            if a["proc"].poll() is None:
                if self.now() >= self.cut:
                    self.stop(a)
                    self.discard(item, "the sitting's time was over")
                    self.report["cut"].append(str(item))
                    self.owed.append(item)
                    self.say(f"cut   {item}: the time was over")
                elif not self.moving(a):
                    self.stop(a)
                    self.fail(item, f"nothing passed the proxy for {self.quiet // 60} minutes")
                else:
                    continue
            elif good(item.dir):
                (item.dir / "identity.json").write_text(json.dumps({"identity": item.identity, "of": item.what}, indent=2) + "\n")
                self.report["made"].append(str(item))
                self.say(f"done  {item} in {(took(item.dir) or 0) / 60:.0f} min")
            else:
                why = why_not(item.dir)
                self.fail(item, why)
            self.active.remove(a)

    def fail(self, item, why):
        item.failures += 1
        self.discard(item, why)
        self.say(f"fail  {item}: {why}")
        if item.failures >= 2:
            self.report["failed"].append(f"{item}: {why}")
        else:
            self.owed.append(item)  # once more; a second failure is reported and left alone

    def link(self, todo):
        """current/ holds exactly the runs the plan asks for that exist."""
        cur = self.root / "current"
        if cur.exists():
            shutil.rmtree(cur)
        cur.mkdir()
        for item in todo:
            if item.dir and good(item.dir) and (item.dir / "identity.json").is_file():
                os.symlink(os.path.relpath(item.dir, cur), cur / item.dir.name)

    def run(self, dry=False):
        if self.digest is None:
            self.digest, _ = manifest.model_digest(self.env.get("COMPARE_MODEL_SERVER", "http://127.0.0.1:11434"),
                                                   self.env.get("COMPARE_MODEL", "qwen3.8:27b"), self.root / "model-digest.json")
        if not self.digest:
            raise SystemExit("the model server does not say which model it serves; a run could not be told from a run on another model")
        todo = items(self.plan)
        owed = self.owed
        for item in todo:
            item.identity, item.what = identify(item, self.plan, self.env, self.digest)
            item.dir = self.runs / f"{item.lane}--{item.name}--r{item.repeat}--{item.identity}"
            if good(item.dir) and not (item.dir / "identity.json").is_file() and self.named(item).is_file():
                # It finished after the queue that started it had gone.
                shutil.copy(self.named(item), item.dir / "identity.json")
            if good(item.dir) and (item.dir / "identity.json").is_file():
                self.report["kept"].append(str(item))
            else:
                if item.dir.exists():
                    self.discard(item, "left unfinished by an earlier sitting")
                owed.append(item)
        self.say(f"plan: {len(todo)} runs, {len(self.report['kept'])} already made, {len(owed)} owed; "
                 f"{(self.deadline - self.began) / 60:.0f} minutes, {self.jobs} at a time")
        if dry:
            for item in owed:
                self.say(f"owed  {item} (expected {self.expected(item) / 60:.0f} min)")
            self.report["left"] = [str(i) for i in owed]
            return self.report
        while owed or self.active:
            self.reap()
            if self.now() >= self.deadline:
                if not self.active:
                    break
                time.sleep(self.tick)  # in the minutes of grace: wait for what is going, start nothing
                continue
            busy = {a["item"].name for a in self.active} & self.alone
            slots = set(range(self.jobs)) - {a["slot"] for a in self.active}
            for item in list(owed):
                if not slots:
                    break
                if item.failures >= 2:
                    owed.remove(item)
                    continue
                # Two runs of such a tool share that tool's own files on disk, so they never overlap.
                if item.name in busy or self.now() + self.expected(item) * 1.15 > self.deadline:
                    continue
                owed.remove(item)
                self.start(item, slots.pop())
                if item.name in self.alone:
                    busy.add(item.name)
            if not self.active:
                break  # nothing running and nothing that still fits
            time.sleep(self.tick)
        self.report["left"] = [str(i) for i in owed if i.failures < 2]
        self.link(todo)
        r = self.report
        self.say(f"sitting over after {(self.now() - self.began) / 60:.0f} min: {len(r['made'])} made, {len(r['kept'])} kept, "
                 f"{len(r['cut'])} cut off, {len(r['failed'])} failed twice, {len(r['left'])} still owed")
        return r

    tick = 10


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("plan")
    ap.add_argument("root")
    ap.add_argument("--minutes", type=float, required=True, help="how long this sitting may take; what is running then is stopped")
    ap.add_argument("--jobs", type=int, default=1, help="runs under way at once, each with its own ports; the model server must answer as many requests at once")
    ap.add_argument("--grace", type=float, default=0, help="minutes past the time in which a run that is already going may still finish; nothing is started in them")
    ap.add_argument("--guess", type=float, default=35, help="minutes a run is expected to take before any has been timed")
    ap.add_argument("--quiet", type=float, default=15, help="minutes without a request through the proxy after which a run is stopped as hanging")
    ap.add_argument("--dry-run", action="store_true", help="say what is owed and start nothing")
    a = ap.parse_args()
    q = Queue(json.loads(Path(a.plan).read_text()), a.root, a.minutes, jobs=a.jobs, guess=a.guess, quiet=a.quiet, grace=a.grace)
    report = q.run(dry=a.dry_run)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
