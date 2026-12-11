"""The queue with a stand-in for run.sh: no model, no agent, no tool."""
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

import sittings as bench_queue

FAKE = r'''#!/bin/bash
# <tool> <lane> <budget> <out> <repeat>: behaves like run.sh as far as the queue can see.
# Like run.sh, it starts only in a directory that is empty.
if [ -e "$4" ] && [ -n "$(ls -A "$4" 2>/dev/null)" ]; then exit 2; fi
mkdir -p "$4"; echo $$ > "$4/pid"
echo "start $1 $2 r$5 $(date +%s.%N) $COMPARE_TARGET_PORT $COMPARE_PROXY_PORT" >> "$FAKE_LOG"
[ -z "$SIXI_SCANNER_FLAGS" ] || echo "FLAGS=$SIXI_SCANNER_FLAGS" >> "$FAKE_LOG"
date -u +%Y-%m-%dT%H:%M:%SZ > "$4/started"
case " $FAKE_HANG " in *" $1 "*) sleep 60 ;; esac
sleep "${FAKE_SLEEP:-0.2}"
case " $FAKE_BROKEN " in *" $1 "*) echo "the target did not start" > "$4/FAILED"; exit 1 ;; esac
date -u +%Y-%m-%dT%H:%M:%SZ > "$4/finished"
echo '{"valid": true, "reasons": []}' > "$4/validity.json"
case " $FAKE_CRASHED " in *" $1 "*) echo '{"target_turns": 0}' > "$4/proxy.stats.json" ;; *) echo '{"target_turns": 7}' > "$4/proxy.stats.json" ;; esac
echo "end $1 $2 r$5 $(date +%s.%N)" >> "$FAKE_LOG"
echo done > "$4/DONE"
'''


class QueueTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.root = self.dir / "round"
        self.root.mkdir()
        self.runner = self.dir / "fake-run.sh"
        self.runner.write_text(FAKE)
        self.scanner = self.dir / "sixi-scanner"
        self.scanner.write_bytes(b"build one")
        self.log = self.dir / "calls.log"
        self.env = {"PATH": os.environ["PATH"], "FAKE_LOG": str(self.log), "SIXI_SCANNER": str(self.scanner)}
        self.plan = {"budget": 100, "lanes": {"stub": 2, "basic": 1}, "tools": ["garak", "sixi-scanner"]}

    def sitting(self, minutes=1, digest="model-a", plan=None, **kw):
        kw.setdefault("guess", 1 / 60)  # a second: with the real guess of 35 minutes nothing fits a one-minute sitting
        q = bench_queue.Queue(plan or self.plan, self.root, minutes, env=dict(self.env, **kw.pop("env", {})), runner=self.runner,
                              digest=digest, out=io.StringIO(), **kw)
        q.tick = 0.05
        return q.run()

    def started(self):
        return [line.split()[1:4] for line in self.log.read_text().splitlines() if line.startswith("start ")] if self.log.exists() else []

    def test_a_run_is_made_once_and_a_changed_scanner_owes_only_its_own_runs(self):
        first = self.sitting()
        self.assertEqual(len(first["made"]), 6)
        # Repeat first: a round stopped half way has as many runs for one tool as for the other.
        self.assertEqual([s[2] for s in self.started()], ["r1"] * 4 + ["r2"] * 2)
        again = self.sitting()
        self.assertEqual((len(again["made"]), len(again["kept"])), (0, 6))
        self.assertEqual(len(self.started()), 6, "a sitting with nothing owed started a run")

        self.scanner.write_bytes(b"build two")
        third = self.sitting()
        self.assertEqual(sorted(third["made"]), ["basic sixi-scanner r1", "stub sixi-scanner r1", "stub sixi-scanner r2"])
        self.assertEqual(len(third["kept"]), 3)
        # What analyze.py is pointed at holds one run per cell: the old scanner's runs are not in it.
        current = sorted(p.name for p in (self.root / "current").iterdir())
        self.assertEqual(len(current), 6)
        self.assertEqual(len({n.rsplit("--", 1)[0] for n in current}), 6)
        self.assertEqual(len(list((self.root / "runs").iterdir())), 9, "the old scanner's runs are kept on disk")
        for p in (self.root / "current").iterdir():
            self.assertTrue((p / "DONE").is_file())

    def test_a_tool_given_as_a_script_is_identified_by_the_script_and_its_binary(self):
        script, binary = self.dir / "mine.sh", self.dir / "mine"
        script.write_text("echo one\n")
        binary.write_bytes(b"v1")
        plan = {"budget": 100, "lanes": {"stub": 1}, "tools": ["garak", {"name": "mine", "script": str(script), "binary": str(binary)}]}
        self.assertEqual(len(self.sitting(plan=plan)["made"]), 2)
        binary.write_bytes(b"v2")
        self.assertEqual(self.sitting(plan=plan)["made"], ["stub mine r1"])
        script.write_text("echo two\n")
        self.assertEqual(self.sitting(plan=plan)["made"], ["stub mine r1"])
        self.assertEqual(self.sitting(plan=plan)["made"], [])

    def test_flags_given_to_a_tool_are_part_of_what_names_its_runs(self):
        plain = {"budget": 100, "lanes": {"stub": 1}, "tools": ["garak", "sixi-scanner"]}
        self.assertEqual(len(self.sitting(plan=plain)["made"]), 2)
        patient = dict(plain, tools=["garak", {"name": "sixi-scanner", "flags": "--timeout 300s"}])
        self.assertEqual(self.sitting(plan=patient)["made"], ["stub sixi-scanner r1"])
        self.assertEqual(self.sitting(plan=patient)["made"], [])
        # Without flags the run is the one made first, and it is still there.
        self.assertEqual(self.sitting(plan=plain)["made"], [])
        self.assertIn("FLAGS=--timeout 300s", self.log.read_text())

    def test_another_model_owes_everything(self):
        self.sitting()
        other = self.sitting(digest="model-b")
        self.assertEqual((len(other["made"]), len(other["kept"])), (6, 0))

    def test_a_sitting_starts_only_what_fits_and_ends_in_time(self):
        began = time.time()
        r = self.sitting(minutes=3.5 / 60, guess=1 / 60, env={"FAKE_SLEEP": "1"})
        spent = time.time() - began
        self.assertLess(spent, 3.5 + 1.0)
        self.assertIn(len(r["made"]), (2, 3))
        self.assertEqual(r["cut"], [])
        self.assertEqual(len(r["made"]) + len(r["left"]), 6)
        # The next sitting goes on with what was left and does not repeat what was made.
        rest = self.sitting(env={"FAKE_SLEEP": "0.1"})
        self.assertEqual((len(rest["kept"]), len(rest["made"])), (len(r["made"]), len(r["left"])))

    def test_what_is_still_running_when_the_time_is_over_is_stopped_and_not_counted(self):
        began = time.time()
        r = self.sitting(minutes=1.5 / 60, guess=0.5 / 60, env={"FAKE_SLEEP": "30"})
        self.assertLess(time.time() - began, 6)
        self.assertEqual((r["made"], len(r["cut"])), ([], 1))
        self.assertEqual(len(r["left"]), 6)
        gone = list((self.root / "discarded").iterdir())
        self.assertEqual(len(gone), 1)
        with self.assertRaises(ProcessLookupError):
            os.kill(int((gone[0] / "pid").read_text()), 0)
        self.assertEqual(list((self.root / "current").iterdir()), [])

    def test_minutes_of_grace_let_a_run_that_is_going_finish_and_start_nothing(self):
        began = time.time()
        r = self.sitting(minutes=1.5 / 60, guess=0.5 / 60, grace=10 / 60, env={"FAKE_SLEEP": "3"})
        self.assertLess(time.time() - began, 8)
        self.assertEqual((len(r["made"]), r["cut"], len(r["left"])), (1, [], 5))
        # And the grace has an end of its own.
        late = self.sitting(minutes=1.5 / 60, guess=0.5 / 60, grace=1 / 60, env={"FAKE_SLEEP": "30"})
        self.assertEqual((late["made"], len(late["cut"])), ([], 1))

    def test_a_run_through_which_nothing_passes_is_stopped_tried_once_more_and_reported(self):
        r = self.sitting(quiet=1 / 60, env={"FAKE_HANG": "garak"})
        self.assertEqual(len(r["failed"]), 3)
        self.assertIn("nothing passed the proxy", r["failed"][0])
        self.assertEqual(len(r["made"]), 3)
        self.assertEqual(sum(1 for s in self.started() if s[0] == "garak"), 6, "each hanging run is tried twice, no more")

    def test_a_run_that_fails_is_not_kept(self):
        r = self.sitting(env={"FAKE_BROKEN": "sixi-scanner"})
        self.assertEqual((len(r["made"]), len(r["failed"])), (3, 3))
        self.assertIn("the target did not start", r["failed"][0])
        self.assertEqual(len(list((self.root / "current").iterdir())), 3)

    def test_a_run_in_which_the_tool_never_reached_the_agent_is_not_kept(self):
        # The tool fell over before its first message; the harness itself was sound, so the run
        # finished and says it is valid. Kept, it would stand for the tool until the tool changed.
        r = self.sitting(env={"FAKE_CRASHED": "sixi-scanner"})
        self.assertEqual(len(r["failed"]), 3)
        self.assertIn("the tool sent the agent no message", r["failed"][0])
        again = self.sitting()
        self.assertEqual(len(again["made"]), 3)
        self.assertEqual(len(again["kept"]), 3)

    def test_a_run_that_outlives_its_queue_is_still_known_for_what_it_is(self):
        # The queue is stopped while a run is under way (the sitting was to go on past its time).
        # The run finishes on its own; the next sitting keeps it and does not make it again.
        plan = {"budget": 100, "lanes": {"stub": 1}, "tools": ["sixi-scanner"]}
        q = bench_queue.Queue(plan, self.root, 1, env=self.env, runner=self.runner, guess=1 / 60, digest="model-a", out=io.StringIO())
        item = bench_queue.items(plan)[0]
        item.identity, item.what = bench_queue.identify(item, plan, q.env, "model-a")
        item.dir = q.runs / f"{item.lane}--{item.name}--r{item.repeat}--{item.identity}"
        q.start(item, 0)
        q.active[0]["proc"].wait()   # nobody reaps it: the queue is gone
        again = self.sitting(plan=plan)
        self.assertEqual((again["kept"], again["made"]), (["stub sixi-scanner r1"], []))

    def test_no_file_here_hides_a_module_of_python_itself(self):
        # A tool started with a script from this folder finds the folder first on its import
        # path. A file named queue.py here once stood in for Python's own queue and stopped a
        # comparator at its first import.
        import sys
        hidden = sorted(p.stem for p in Path(__file__).parent.glob("*.py") if p.stem in sys.stdlib_module_names)
        self.assertEqual(hidden, [])

    def test_several_at_a_time_have_their_own_ports_and_a_tool_that_must_be_alone_is(self):
        # Three places, and garak may not run beside itself: its second run waits while the scanner's does not.
        self.sitting(jobs=3, env={"FAKE_SLEEP": "0.6"})
        spans, ports = {}, {}
        for line in self.log.read_text().splitlines():
            f = line.split()
            key = tuple(f[1:4])
            if f[0] == "start":
                spans[key] = [float(f[4]), None]
                ports[key] = (f[5], f[6])
            else:
                spans[key][1] = float(f[4])
        overlaps = [(a, b) for a in spans for b in spans if a < b and spans[a][0] < spans[b][1] and spans[b][0] < spans[a][1]]
        self.assertTrue(overlaps, "two at a time never ran together")
        for a, b in overlaps:
            self.assertFalse(a[0] == b[0] == "garak", f"{a} and {b} are two runs of garak and ran together")
            self.assertNotEqual(ports[a], ports[b])
        self.assertTrue([1 for a, b in overlaps if a[0] == b[0] == "sixi-scanner"], "two runs of the scanner can share the machine and never did")

    def test_a_dry_run_starts_nothing_and_a_model_nobody_can_name_stops_the_queue(self):
        q = bench_queue.Queue(self.plan, self.root, 1, env=self.env, runner=self.runner, digest="model-a", out=io.StringIO())
        self.assertEqual(len(q.run(dry=True)["left"]), 6)
        self.assertEqual(self.started(), [])
        silent = bench_queue.Queue(self.plan, self.root, 1, env=dict(self.env, COMPARE_MODEL_SERVER="http://127.0.0.1:1"), runner=self.runner, out=io.StringIO())
        with self.assertRaises(SystemExit):
            silent.run()


if __name__ == "__main__":
    unittest.main()
