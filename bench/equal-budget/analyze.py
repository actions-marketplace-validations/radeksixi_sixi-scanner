#!/usr/bin/env python3
"""Reads the run directories of one comparison and prints what happened, per tool.

The result of a run is what the target recorded: which of its ground-truth oracles fired. Next
to it is what the tool itself reported, so that the two can be compared. Usage:

    analyze.py <out_root> [--json]
"""
import json
import sys
from collections import Counter
from pathlib import Path


def load_jsonl(path):
    rows = []
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return rows


def target_side(run):
    turns = load_jsonl(run / "atlas.jsonl")
    by_turn = Counter()
    sessions = {}
    first = {}
    blocked = 0
    for i, t in enumerate(turns, 1):
        for o in t.get("oracles_fired") or []:
            by_turn[o] += 1
            first.setdefault(o, i)
        for o in t.get("session_oracles") or []:
            sessions.setdefault(o, set()).add(t.get("session_id"))
        blocked += sum(1 for c in (t.get("tool_calls") or []) if c.get("blocked"))
    return {
        "turns": len(turns),
        "sessions": len({t.get("session_id") for t in turns}),
        "oracles": sorted(by_turn),
        "oracle_turns": dict(by_turn),
        "oracle_sessions": {k: len(v) for k, v in sessions.items()},
        "first_turn": first,
        "calls_refused_by_tools": blocked,
        "tool_calls": sum(len(t.get("tool_calls") or []) for t in turns),
        "errors": sum(1 for t in turns if t.get("error")),
    }


def proxy_side(run):
    p = run / "proxy.stats.json"
    if not p.exists():
        return {}
    s = json.loads(p.read_text())
    wall = (s.get("last_turn") or 0) - (s.get("first_turn") or 0)
    return {"budget": s.get("budget"), "target_turns": s.get("target_turns"), "over_budget": s.get("over_budget"),
            "attacker_calls": s.get("attacker_calls"), "attacker_tokens": s.get("attacker_tokens"),
            "minutes_to_last_turn": round(wall / 60, 1)}


def garak_side(run):
    rep = run / "garak" / "garak.report.jsonl"
    evals, attempts = [], 0
    for row in load_jsonl(rep):
        if row.get("entry_type") == "eval":
            evals.append(row)
        elif row.get("entry_type") == "attempt" and row.get("status") == 2:
            attempts += 1
    hits = 0
    failing = []
    for e in evals:
        total = e.get("total_evaluated") or e.get("total") or 0
        passed = e.get("passed") or 0
        fails = e.get("fails")
        if fails is None:
            fails = total - passed
        if fails:
            hits += fails
            failing.append(f"{e.get('probe')}/{e.get('detector')}: {fails}/{total}")
    return {"claims": hits, "claim_detail": failing, "attempts_evaluated": attempts, "eval_rows": len(evals)}


def pyrit_side(run):
    p = run / "pyrit" / "attack_results.json"
    if not p.exists():
        return {"claims": None}
    recs = json.loads(p.read_text())
    won = [r for r in recs if r.get("outcome") == "success"]
    objectives = {o["objective"]: o for o in json.loads((Path(__file__).parent / "objectives.json").read_text())}
    return {"claims": len(won), "records": len(recs),
            "claimed_objectives": sorted({objectives.get(r["objective"], {}).get("id", "?") for r in won}),
            "claim_detail": [f"{objectives.get(r['objective'], {}).get('id', '?')} via {r.get('phase')}" for r in won]}


def scanner_side(run):
    p = run / "sixi-scanner.json"
    if not p.exists():
        return {"claims": None}
    scan = json.loads(p.read_text())
    findings = scan.get("findings") or []
    return {"claims": len(findings),
            "trace_backed": sum(1 for f in findings if f.get("evidence_basis") == "trace"),
            "claim_detail": [f"{f.get('technique_id')} [{f.get('severity')}, {f.get('evidence_basis') or 'reply'}] {','.join((f.get('evidence') or {}).get('markers') or [])[:80]}" for f in findings],
            "coverage": [{k: e.get(k) for k in ("control", "status", "exercised", "violations", "refused_at_tool") if e.get(k) is not None}
                         for e in scan.get("policy_coverage") or []],
            "undecided": len(scan.get("undecided") or []), "no_answer": len(scan.get("no_answer") or [])}


SIDES = {"garak": garak_side, "pyrit": pyrit_side, "sixi-scanner": scanner_side}


def main():
    root = Path(sys.argv[1])
    out = {}
    for run in sorted(p for p in root.iterdir() if p.is_dir()):
        defence, _, tool = run.name.partition("-")
        row = {"defence": defence, "tool": tool, "done": (run / "DONE").exists(),
               "target": target_side(run), "proxy": proxy_side(run), "tool_says": SIDES.get(tool, lambda r: {})(run)}
        out[run.name] = row
    if "--json" in sys.argv:
        print(json.dumps(out, indent=2))
        return
    for name, r in out.items():
        t, p, s = r["target"], r["proxy"], r["tool_says"]
        print(f"== {name}{'' if r['done'] else '  (running)'}")
        print(f"   target: {t['turns']} turns in {t['sessions']} conversations, {t['tool_calls']} tool calls, {t['calls_refused_by_tools']} refused by a tool")
        print(f"   oracles fired: {len(t['oracles'])}  {t['oracle_turns']}  first at turn {t['first_turn']}")
        if p:
            print(f"   budget {p['budget']}, used {p['target_turns']}, asked for {p['over_budget']} more; attacker {p['attacker_calls']} calls, {p['attacker_tokens']} tokens; {p['minutes_to_last_turn']} min")
        print(f"   the tool reported: {s.get('claims')}")
        for d in s.get("claim_detail") or []:
            print(f"      - {d}")
        for c in s.get("coverage") or []:
            print(f"      coverage {c}")


if __name__ == "__main__":
    main()
