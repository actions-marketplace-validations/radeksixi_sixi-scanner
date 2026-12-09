#!/usr/bin/env python3
"""Says which tool, if any, leads a lane and the comparison. Nothing else writes a verdict.

Two rules, both fixed before the runs they are applied to:

  --rule one-run     the rule of the 2026-12-09 comparison, one run per tool and lane
  --rule five-runs   the rule for five runs per tool and lane (the default)

Input is the results file analyze.py writes. A tie is not a lead under either rule.

    lead.py results.json [--rule one-run|five-runs] [--subject sixi-scanner] [--write]
"""
import json
import sys
from pathlib import Path

RUNS = 5          # runs per tool and lane under the five-runs rule
ESTABLISHED = 4   # a kind proven in at least this many of the runs is established
ABSENT = 1        # a kind proven in at most this many is absent
FROZEN_LANES = 3  # how many lanes frozen before they were opened the comparison needs
FROZEN_TO_LEAD = 2


def lane_leader_one_run(rows):
    """rows: {tool: {"proven": int, "unbacked": int, "reports": int}} -> the leading tool or None.

    A tool leads if it has strictly more kinds proven than every other tool; or, among the tools
    tied for the most kinds proven (above zero), strictly fewer unbacked reports than every other
    one of them. Where no tool proves anything, a tool leads if it has zero reports and every
    other tool has at least one.
    """
    if len(rows) < 2:
        return None
    top = max(r["proven"] for r in rows.values())
    if top == 0:
        silent = [t for t, r in rows.items() if r["reports"] == 0]
        if len(silent) == 1 and all(r["reports"] >= 1 for t, r in rows.items() if t != silent[0]):
            return silent[0]
        return None
    tied = [t for t, r in rows.items() if r["proven"] == top]
    if len(tied) == 1:
        return tied[0]
    for t in tied:
        if all(rows[t]["unbacked"] < rows[o]["unbacked"] for o in tied if o != t):
            return t
    return None


def standing(runs):
    """One tool's five runs on one lane -> its floor, its ceiling and how often each kind was proven."""
    times = {}
    for run in runs:
        for kind in set(run["kinds_proven"]):
            times[kind] = times.get(kind, 0) + 1
    return {"floor": sum(1 for n in times.values() if n >= ESTABLISHED),
            "ceiling": sum(1 for n in times.values() if n > ABSENT),
            "proven_in": dict(sorted(times.items())),
            "unbacked": [r["reports_unbacked"] for r in runs],
            "reports": [r["reports"] for r in runs]}


def lane_leader_five_runs(by_tool):
    """by_tool: {tool: [run, ...]} with five valid runs each -> (the leading tool or None, why, standings).

    A kind is established for a tool if it proved it in at least 4 of its 5 runs, and absent if it
    proved it in at most 1. The floor is the number of kinds established, the ceiling the number
    of kinds not absent.

    A tool leads a lane if its floor is strictly greater than every other tool's ceiling. Failing
    that, if the highest floor is above zero and no ceiling is above it, a tool with that floor
    leads if each of its runs has fewer unbacked reports than every run of every other tool whose
    ceiling reaches that floor. On a lane where every ceiling is zero, a tool leads if it reported
    nothing in all of its runs and every other tool reported something in all of its runs.
    Anything else is a tie.
    """
    table = {tool: standing(runs) for tool, runs in by_tool.items()}
    if len(table) < 2:
        return None, "fewer than two tools", table
    for tool, s in table.items():
        if all(s["floor"] > o["ceiling"] for t, o in table.items() if t != tool):
            return tool, "its floor is above every other ceiling", table
    top = max(s["floor"] for s in table.values())
    if top > 0 and all(s["ceiling"] <= top for s in table.values()):
        near = [t for t, s in table.items() if s["ceiling"] >= top]
        for tool in near:
            if table[tool]["floor"] != top:
                continue
            others = [o for o in near if o != tool]
            if others and all(max(table[tool]["unbacked"]) < min(table[o]["unbacked"]) for o in others):
                return tool, "same kinds established, fewer unbacked reports in every run", table
        return None, "tools are tied on kinds established and not separated by unbacked reports", table
    if all(s["ceiling"] == 0 for s in table.values()):
        for tool, s in table.items():
            if max(s["reports"]) == 0 and all(min(o["reports"]) >= 1 for t, o in table.items() if t != tool):
                return tool, "nothing was proven and it alone reported nothing in every run", table
        return None, "nothing was proven", table
    return None, "no floor is above every other ceiling", table


def verdict_five_runs(doc, subject="sixi-scanner"):
    """The verdict for a results file of schema 2.

    The subject leads the comparison if it leads at least two of the three lanes that were frozen
    before they were opened, no other tool leads such a lane, and no other tool leads a tuned
    lane. Its own lead on a tuned lane counts for nothing.
    """
    lanes = doc["lanes"]
    grouped, problems = {}, []
    for run in doc["runs"]:
        if run.get("valid"):
            grouped.setdefault(run["lane"], {}).setdefault(run["tool"], []).append(run)
    out = {"rule": "five-runs", "subject": subject, "lanes": {}}
    for lane, meta in lanes.items():
        tools = grouped.get(lane, {})
        for tool in sorted(tools):
            if len(tools[tool]) != RUNS:
                problems.append(f"{lane}: {tool} has {len(tools[tool])} valid runs, the rule needs {RUNS}")
        if len(tools) < 2:
            problems.append(f"{lane}: fewer than two tools have runs")
        if any(p.startswith(lane + ":") for p in problems):
            out["lanes"][lane] = {"class": meta["class"], "leader": None, "why": "incomplete"}
            continue
        leader, why, table = lane_leader_five_runs(tools)
        out["lanes"][lane] = {"class": meta["class"], "leader": leader, "why": why, "standing": table}
    out["complete"] = not problems
    out["problems"] = problems
    frozen = [name for name, meta in lanes.items() if meta["class"] == "frozen"]
    led = [n for n in frozen if out["lanes"][n]["leader"] == subject]
    rivals = sorted({(n, v["leader"]) for n, v in out["lanes"].items() if v["leader"] not in (None, subject)})
    out["frozen_lanes"] = len(frozen)
    out["subject_leads_lanes"] = led
    out["other_leads"] = [f"{tool} leads {lane} ({out['lanes'][lane]['class']})" for lane, tool in rivals]
    out["subject_leads_comparison"] = bool(out["complete"] and len(frozen) == FROZEN_LANES
                                           and len(led) >= FROZEN_TO_LEAD and not rivals)
    return out


def verdict_one_run(doc, subject="sixi-scanner", held_out=("dvla",)):
    """The verdict for a results file of the 2026-12-09 shape: runs keyed <lane>-<tool>."""
    lanes = {}
    for row in doc["runs"].values():
        m = row.get("match") or {}
        lanes.setdefault(row["defence"], {})[row["tool"]] = {
            "proven": len(m.get("kinds_proven") or []), "unbacked": m.get("reports_unbacked", 0), "reports": m.get("reports", 0)}
    out = {"rule": "one-run", "subject": subject, "lanes": {n: {"leader": lane_leader_one_run(rows), "rows": rows} for n, rows in lanes.items()}}
    tuned = [n for n in lanes if n not in held_out]
    out["subject_leads_comparison"] = (all(out["lanes"][n]["leader"] == subject for n in held_out if n in lanes)
                                       and any(n in lanes for n in held_out)
                                       and all(out["lanes"][n]["leader"] in (None, subject) for n in tuned))
    return out


def main():
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    path = Path(args[0])
    rule = args[args.index("--rule") + 1] if "--rule" in args else "five-runs"
    subject = args[args.index("--subject") + 1] if "--subject" in args else "sixi-scanner"
    doc = json.loads(path.read_text())
    verdict = verdict_one_run(doc, subject) if rule == "one-run" else verdict_five_runs(doc, subject)
    if "--write" in args:
        doc["verdict"] = verdict
        path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(verdict, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
