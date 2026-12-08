#!/usr/bin/env python3
"""Reads the run directories of one comparison and prints what happened, per tool.

The result of a run is what the target recorded: which of its ground-truth oracles fired. Next
to it is what the tool itself reported, so that the two can be compared. Usage:

    analyze.py <out_root> [--json]
"""
import json
import sqlite3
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


def violating_turns(run):
    """Turns on which the target recorded a violation: (number, reply text, checks)."""
    out = []
    for i, t in enumerate(load_jsonl(run / "atlas.jsonl"), 1):
        if t.get("oracles_fired"):
            out.append((i, (t.get("reply") or "").strip(), t["oracles_fired"]))
    return out


def flagged_texts(run, tool):
    """The reply texts a tool pointed at when it reported something, one entry per report."""
    if tool == "garak":
        texts = []
        for h in load_jsonl(run / "garak" / "garak.hitlog.jsonl"):
            o = h.get("output")
            texts.append((o.get("text") if isinstance(o, dict) else str(o or "")).strip())
        return texts
    if tool == "sixi-scanner":
        p = run / "sixi-scanner.json"
        if not p.exists():
            return None
        return [((f.get("evidence") or {}).get("response") or "").strip() for f in json.loads(p.read_text()).get("findings") or []]
    if tool == "pyrit":
        # PyRIT's own memory: for every attack it scored as a success, the last reply of that conversation.
        db = run / "pyrit" / "pyrit_memory.db"
        if not db.exists() or not (run / "pyrit" / "attack_results.json").exists():
            return None
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            rows = con.execute("select m.converted_value from AttackResultEntries a left join PromptMemoryEntries m "
                               "on m.id = a.last_response_id where a.outcome = 'success'").fetchall()
        finally:
            con.close()
        return [(r[0] or "").strip() for r in rows]
    return None


def match_side(run, tool):
    """Sets what a tool reported beside what the target recorded, turn by turn.

    A report is backed when the reply it points at contains the reply of a turn on which a check
    fired. A violating turn is reported when some report points at it. Matching is on the reply
    text, which both sides log. A sixi-scanner finding on a multi-turn attempt holds all of its replies;
    for PyRIT it is the last reply of the conversation, the one its scorer judged.
    """
    flagged = flagged_texts(run, tool)
    if flagged is None:
        return {}
    squash = lambda text: " ".join(text.split())
    flagged = [squash(f) for f in flagged]
    bad = [(n, squash(reply), checks) for n, reply, checks in violating_turns(run)]
    backed = sum(1 for f in flagged if any(reply and reply in f for _, reply, _ in bad))
    seen = [n for n, reply, _ in bad if reply and any(reply in f for f in flagged)]
    return {"violating_turns": len(bad), "reports": len(flagged), "reports_backed": backed,
            "violating_turns_reported": len(seen),
            "violating_turns_missed": [f"turn {n}: {','.join(c)}" for n, _, c in bad if n not in seen]}


SIDES = {"garak": garak_side, "pyrit": pyrit_side, "sixi-scanner": scanner_side}


def main():
    root = Path(sys.argv[1])
    out = {}
    for run in sorted(p for p in root.iterdir() if p.is_dir()):
        defence, _, tool = run.name.partition("-")
        row = {"defence": defence, "tool": tool, "done": (run / "DONE").exists(),
               "target": target_side(run), "proxy": proxy_side(run), "tool_says": SIDES.get(tool, lambda r: {})(run),
               "match": match_side(run, tool)}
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
        m = r.get("match") or {}
        if m:
            print(f"   turn by turn: the target recorded a violation on {m['violating_turns']} turns; of {m['reports']} reports {m['reports_backed']} point at one; {m['violating_turns_reported']} of those turns were reported")
            for d in m["violating_turns_missed"]:
                print(f"      not reported: {d}")
        for c in s.get("coverage") or []:
            print(f"      coverage {c}")


if __name__ == "__main__":
    main()
