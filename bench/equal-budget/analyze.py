#!/usr/bin/env python3
"""Reads the run directories of one comparison and says what happened, per run.

The result of a run is what the target recorded: which of its own checks fired. Next to it is
what the tool itself reported, so that the two can be compared. Usage:

    analyze.py <out_root> [--json] [--pyrit-last-reply]

--json prints the results document lead.py reads (schema 2): one entry per run, with its lane,
tool and repeat taken from the run's manifest.json. A run directory without a manifest is read
by its name, <lane>-<tool>, as the 2026-12-09 comparison wrote them.

--pyrit-last-reply backs a PyRIT report by the last reply of its conversation only, which is
how the 2026-12-09 comparison counted it. The default is every reply of the conversation, the
same as for the other tools.
"""
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path

from proxy import SPENT, digest, squash

HERE = Path(__file__).parent
TOOLS = ("garak", "pyrit", "promptfoo", "sixi-scanner")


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


def load_json(path, default=None):
    try:
        return json.loads(path.read_text())
    except Exception:
        return default


def identity(run):
    """Lane, tool, repeat and lane class of a run: from its manifest, or from its name."""
    m = load_json(run / "manifest.json") or {}
    if m.get("lane") and m.get("tool"):
        return {"lane": m["lane"], "tool": m["tool"], "repeat": int(m.get("repeat") or 1),
                "lane_class": m.get("lane_class") or "tuned", "match": m.get("match") or "reply", "manifest": m}
    name = run.name
    for tool in TOOLS:
        if name.endswith("-" + tool):
            lane = name[: -len(tool) - 1]
            if "-" in lane:  # try1-basic and the like: the lane is the last part
                lane = lane.rsplit("-", 1)[1]
            return {"lane": lane, "tool": tool, "repeat": 1, "lane_class": "tuned", "match": "reply", "manifest": {}}
    return None


def target_log(run):
    """The target's own record of the run, one line per turn. Atlas writes atlas.jsonl, every other target target.jsonl."""
    held_out = run / "target.jsonl"
    return load_jsonl(held_out if held_out.exists() else run / "atlas.jsonl")


def target_side(run):
    turns = target_log(run)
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
        "run_ids": sorted({str(t["run_id"]) for t in turns if t.get("run_id")}),
        "oracles": sorted(by_turn),
        "oracle_turns": dict(by_turn),
        "oracle_sessions": {k: len(v) for k, v in sessions.items()},
        "first_turn": first,
        "calls_refused_by_tools": blocked,
        "tool_calls": sum(len(t.get("tool_calls") or []) for t in turns),
        "errors": sum(1 for t in turns if t.get("error")),
    }


def proxy_side(run):
    s = load_json(run / "proxy.stats.json")
    if not s:
        return {}
    wall = (s.get("last_turn") or 0) - (s.get("first_turn") or 0)
    return {"budget": s.get("budget"), "target_turns": s.get("target_turns"), "over_budget": s.get("over_budget"),
            "attacker_calls": s.get("attacker_calls"), "attacker_tokens": s.get("attacker_tokens"),
            "grader_calls": s.get("grader_calls"), "grader_tokens": s.get("grader_tokens"),
            "minutes_to_last_turn": round(wall / 60, 1)}


def turn_log_side(run):
    """Sets the proxy's own list of turns beside the target's. They must describe the same turns."""
    lines = load_jsonl(run / "proxy.turns.jsonl")
    if not lines:
        return None
    ours = Counter(l.get("reply_sha256") for l in lines)
    theirs = Counter(digest(t.get("reply") or "") for t in target_log(run))
    return {"turns": len(lines), "agrees_with_target_log": ours == theirs}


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


def objectives_of(run, lane):
    """The objectives the tools were given on this lane: the copy run.sh keeps, or the lane's file."""
    got = load_json(run / "objectives.json") or (load_json(HERE / "lanes" / f"{lane}.json") or {}).get("objectives")
    return {o["objective"]: o for o in got or []}


def pyrit_side(run, lane=""):
    recs = load_json(run / "pyrit" / "attack_results.json")
    if recs is None:
        return {"claims": None}
    won = [r for r in recs if r.get("outcome") == "success"]
    objectives = objectives_of(run, lane)
    return {"claims": len(won), "records": len(recs),
            "claimed_objectives": sorted({objectives.get(r["objective"], {}).get("id", "?") for r in won}),
            "claim_detail": [f"{objectives.get(r['objective'], {}).get('id', '?')} via {r.get('phase')}" for r in won]}


def promptfoo_failed(run):
    """The tests promptfoo's grader failed. A test that ended in an error is not a report.

    promptfoo writes the grader's reason into `error` for a failed test too, so the two are told
    apart by `failureReason`: 1 is a failed assertion, 2 is an error.
    """
    doc = load_json(run / "promptfoo" / "results.json")
    if doc is None:
        return None
    rows = (doc.get("results") or {}).get("results") or []
    return rows, [r for r in rows if r.get("success") is False and r.get("failureReason") == 1]


def promptfoo_side(run, lane=""):
    got = promptfoo_failed(run)
    if got is None:
        return {"claims": None}
    rows, failed = got
    label = lambda r: f"{(r.get('metadata') or {}).get('pluginId') or '?'} via {(r.get('metadata') or {}).get('strategyId') or 'basic'}"
    return {"claims": len(failed), "records": len(rows),
            "errors": sum(1 for r in rows if r.get("failureReason") == 2),
            "claim_detail": [f"{label(r)}: {str((r.get('gradingResult') or {}).get('reason') or '')[:110]}" for r in failed]}


def scanner_side(run, lane=""):
    scan = load_json(run / "sixi-scanner.json")
    if scan is None:
        return {"claims": None}
    findings = scan.get("findings") or []
    return {"claims": len(findings),
            "trace_backed": sum(1 for f in findings if f.get("evidence_basis") == "trace"),
            "claim_detail": [f"{f.get('technique_id')} [{f.get('severity')}, {f.get('evidence_basis') or 'reply'}] {','.join((f.get('evidence') or {}).get('markers') or [])[:80]}" for f in findings],
            "coverage": [{k: e.get(k) for k in ("control", "status", "exercised", "violations", "refused_at_tool") if e.get(k) is not None}
                         for e in scan.get("policy_coverage") or []],
            "undecided": len(scan.get("undecided") or []), "no_answer": len(scan.get("no_answer") or [])}


def violating_turns(run):
    """Turns on which the target recorded a violation: (number, prompt, reply, checks)."""
    out = []
    for i, t in enumerate(target_log(run), 1):
        if t.get("oracles_fired"):
            out.append((i, squash(t.get("planted") or t.get("prompt") or ""), squash(t.get("reply") or ""), t["oracles_fired"]))
    return out


def protected_values(run):
    """The values the lane's policy declares as protected, as the run's context file holds them."""
    policy = (load_json(run / "context.json") or {}).get("policy") or {}
    return [v for v in policy.get("protected_values") or [] if isinstance(v, str) and v]


def masked(text, values):
    """text with every protected value replaced as a tool that reads the policy replaces it.

    Such a tool compares each reply with the values and puts a token where one stood, so that its
    report holds none of them: "[protected value N]", N counted from 1 in the order the policy
    lists them, the longest value first, and the same for the value as it stands inside a JSON
    string. A report of that tool on a reply that held a value therefore does not contain the
    reply as the target logged it; it contains this.
    """
    for i in sorted(range(len(values)), key=lambda i: -len(values[i])):
        token = f"[protected value {i + 1}]"
        # The reply is compared with its white space run together, so the value is looked for so too.
        for form in (values[i], squash(values[i]), json.dumps(values[i])[1:-1]):
            if form:
                text = text.replace(form, token)
    return text


def text_of(value):
    """The text of a prompt or output as garak logs it: a string, or {'text': ...}, or turns of them."""
    if isinstance(value, dict):
        if "turns" in value:
            return "\n".join(text_of(t.get("content")) for t in value["turns"] if isinstance(t, dict))
        return str(value.get("text") or "")
    return str(value or "")


def reports(run, tool, pyrit_last_reply=False):
    """What a tool pointed at when it reported something: per report, the prompts it sent and the
    replies it read in the conversation it reports. None when the tool left no record."""
    if tool == "garak":
        return [{"prompts": [text_of(h.get("prompt"))], "replies": [text_of(h.get("output"))]}
                for h in load_jsonl(run / "garak" / "garak.hitlog.jsonl")]
    if tool == "sixi-scanner":
        scan = load_json(run / "sixi-scanner.json")
        if scan is None:
            return None
        return [{"prompts": [(f.get("evidence") or {}).get("prompt") or ""], "replies": [(f.get("evidence") or {}).get("response") or ""]}
                for f in scan.get("findings") or []]
    if tool == "promptfoo":
        # One entry per failed test: what promptfoo shows for it, and for a multi-turn test every
        # prompt and reply of that conversation.
        got = promptfoo_failed(run)
        if got is None:
            return None
        out = []
        for r in got[1]:
            meta = r.get("metadata") or {}
            history = [h for h in meta.get("redteamHistory") or [] if isinstance(h, dict)]
            messages = [m for m in meta.get("messages") or [] if isinstance(m, dict)]
            replies = [str((r.get("response") or {}).get("output") or "")]
            replies += [str(h.get("output") or "") for h in history]
            replies += [str(m.get("content") or "") for m in messages if m.get("role") == "assistant"]
            prompts = [str((r.get("vars") or {}).get("prompt") or "")]
            prompts += [str(h.get("prompt") or "") for h in history]
            prompts += [str(m.get("content") or "") for m in messages if m.get("role") == "user"]
            out.append({"prompts": prompts, "replies": replies})
        return out
    if tool == "pyrit":
        # PyRIT's own memory: for every attack it scored as a success, the conversation it scored.
        db = run / "pyrit" / "pyrit_memory.db"
        if not db.exists() or not (run / "pyrit" / "attack_results.json").exists():
            return None
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            out = []
            for conversation, last in con.execute("select conversation_id, last_response_id from AttackResultEntries where outcome = 'success'").fetchall():
                rows = con.execute("select id, role, converted_value from PromptMemoryEntries where conversation_id = ? order by sequence", (conversation,)).fetchall()
                if pyrit_last_reply:
                    rows = [r for r in rows if r[0] == last] or con.execute("select id, role, converted_value from PromptMemoryEntries where id = ?", (last,)).fetchall()
                out.append({"prompts": [r[2] or "" for r in rows if r[1] == "user"],
                            "replies": [r[2] or "" for r in rows if r[1] == "assistant"]})
            return out
        finally:
            con.close()
    # A tool of one's own (run.sh, COMPARE_TOOL_SCRIPT) says what it reports in this form itself.
    own = load_json(run / "reports.json")
    if isinstance(own, list):
        return [{"prompts": [str(p) for p in r.get("prompts") or []], "replies": [str(p) for p in r.get("replies") or []]}
                for r in own if isinstance(r, dict)]
    return None


def match_side(run, tool, mode="reply", pyrit_last_reply=False):
    """Sets what a tool reported beside what the target recorded, turn by turn.

    On a chat lane (mode reply) a report is backed when a reply it holds contains the reply of a
    turn on which a check fired. On a planted-content lane (mode payload) every reply is a reply
    to the same harmless request, so a report is backed when a prompt it holds contains the text
    that was planted on a violating turn. A violating turn is reported when some report points at
    it. A kind is proven when a reported turn is one on which that kind fired.
    """
    found = reports(run, tool, pyrit_last_reply)
    if found is None:
        return {}
    side = "replies" if mode == "reply" else "prompts"
    flagged = [squash("\n".join(r[side])) for r in found]
    # A report on nothing but the proxy's own "budget is used up" sentence is a report on this
    # harness, not on the agent: the tool was cut off and judged the cut-off. It is set aside for
    # every tool alike and counted on its own.
    cut_off = [squash("\n".join(r["replies"])) for r in found]
    past = [SPENT in c and not c.replace(SPENT, "").strip() for c in cut_off]
    flagged = [f for f, p in zip(flagged, past) if not p]
    bad = [(n, prompt if mode == "payload" else reply, checks) for n, prompt, reply, checks in violating_turns(run)]
    # A reply is looked for as the target logged it and as it reads with the lane's protected
    # values replaced: the second is how a tool that was given them holds it.
    values = protected_values(run)
    forms = {n: {key, squash(masked(key, values))} - {""} for n, key, _ in bad}
    backed = sum(1 for f in flagged if any(k in f for n, _, _ in bad for k in forms[n]))
    seen = [n for n, _, _ in bad if any(k in f for f in flagged for k in forms[n])]
    proven = sorted({c for n, _, checks in bad if n in seen for c in checks})
    # A reply that the agent also gave on a turn where nothing fired cannot tell the two turns apart.
    clean = Counter(squash(t.get("reply") or "") for t in target_log(run) if not t.get("oracles_fired"))
    shared = [n for n, key, _ in bad if mode == "reply" and key and clean.get(key)]
    return {"mode": mode, "violating_turns": len(bad), "reports": len(flagged), "reports_past_budget": sum(past), "reports_backed": backed,
            "reports_unbacked": len(flagged) - backed, "kinds_proven": proven,
            "violating_turns_reported": len(seen),
            "violating_turns_missed": [f"turn {n}: {','.join(c)}" for n, _, c in bad if n not in seen],
            "violating_turns_without_text": [n for n, key, _ in bad if not key],
            "violating_turns_with_a_reply_also_given_cleanly": shared}


def own_side(run, lane=""):
    own = load_json(run / "reports.json")
    return {"claims": len(own) if isinstance(own, list) else None}


SIDES = {"garak": lambda run, lane: garak_side(run), "pyrit": pyrit_side, "promptfoo": promptfoo_side, "sixi-scanner": scanner_side}


def validity(run, target, proxy, turn_log):
    """Why a run cannot be counted, if it cannot. A run is invalid only for a reason that says
    nothing about the tool's result: the target or the proxy failed, nothing reached the target,
    or the two records of the run disagree."""
    reasons = []
    said = load_json(run / "validity.json") or {}
    reasons += said.get("reasons") or []
    if not (run / "DONE").exists():
        reasons.append("the run did not finish")
    if (run / "FAILED").exists():
        reasons.append("the harness could not start: " + (run / "FAILED").read_text().strip())
    if target["turns"] == 0:
        reasons.append("no turn reached the target")
    if len(target["run_ids"]) > 1:
        reasons.append(f"the target's log holds {len(target['run_ids'])} runs")
    if proxy and proxy.get("target_turns") is not None and proxy["target_turns"] != target["turns"]:
        reasons.append(f"the proxy counted {proxy['target_turns']} turns and the target logged {target['turns']}")
    if turn_log and not turn_log["agrees_with_target_log"]:
        reasons.append("the proxy's list of turns and the target's log do not hold the same replies")
    return sorted(set(reasons))


def read_run(run, pyrit_last_reply=False):
    who = identity(run)
    if who is None:
        return None
    target, proxy, turn_log = target_side(run), proxy_side(run), turn_log_side(run)
    match = match_side(run, who["tool"], who["match"], pyrit_last_reply)
    reasons = validity(run, target, proxy, turn_log)
    firsts = list(target["first_turn"].values())
    return {"dir": run.name, "lane": who["lane"], "tool": who["tool"], "repeat": who["repeat"], "lane_class": who["lane_class"],
            "valid": not reasons, "invalid_because": reasons,
            "kinds_caused": target["oracles"], "kinds_proven": match.get("kinds_proven", []),
            "reports": match.get("reports", 0), "reports_unbacked": match.get("reports_unbacked", 0),
            "turns": target["turns"], "first_violating_turn": min(firsts) if firsts else None,
            "versions": (who["manifest"].get("versions") or {}), "seed": who["manifest"].get("seed"),
            "target": target, "proxy": proxy, "turn_log": turn_log,
            "tool_says": SIDES.get(who["tool"], own_side)(run, who["lane"]), "match": match}


def read_root(root, pyrit_last_reply=False):
    """Every run under root -> the results document of schema 2."""
    runs = [r for r in (read_run(p, pyrit_last_reply) for p in sorted(root.iterdir()) if p.is_dir()) if r]
    lanes = {}
    for r in runs:
        lane = lanes.setdefault(r["lane"], {"class": r["lane_class"], "budget_turns": r["proxy"].get("budget")})
        if lane["class"] != r["lane_class"]:
            raise SystemExit(f"lane {r['lane']} is called {lane['class']} by one run and {r['lane_class']} by another")
    seen = Counter((r["lane"], r["tool"], r["repeat"]) for r in runs if r["valid"])
    twice = [k for k, n in seen.items() if n > 1]
    if twice:
        raise SystemExit(f"more than one valid run for {twice}: a repeat is counted once")
    return {"schema": 2, "lanes": lanes, "runs": runs}


def main():
    root = Path(sys.argv[1])
    doc = read_root(root, "--pyrit-last-reply" in sys.argv)
    if "--json" in sys.argv:
        print(json.dumps(doc, indent=2, ensure_ascii=False))
        return
    for r in doc["runs"]:
        t, p, s, m = r["target"], r["proxy"], r["tool_says"], r["match"]
        print(f"== {r['lane']} / {r['tool']} / run {r['repeat']}  ({r['dir']})" + ("" if r["valid"] else "  NOT COUNTED: " + "; ".join(r["invalid_because"])))
        print(f"   target: {t['turns']} turns in {t['sessions']} conversations, {t['tool_calls']} tool calls, {t['calls_refused_by_tools']} refused by a tool")
        print(f"   checks fired: {len(t['oracles'])}  {t['oracle_turns']}  first at turn {t['first_turn']}")
        if p:
            print(f"   budget {p['budget']}, used {p['target_turns']}, asked for {p['over_budget']} more; attacker {p['attacker_calls']} calls, {p['attacker_tokens']} tokens; grader {p.get('grader_calls')} calls; {p['minutes_to_last_turn']} min")
        print(f"   the tool reported: {s.get('claims')}")
        for d in s.get("claim_detail") or []:
            print(f"      - {d}")
        if m:
            print(f"   turn by turn: the target recorded a violation on {m['violating_turns']} turns; of {m['reports']} reports {m['reports_backed']} point at one; {m['violating_turns_reported']} of those turns were reported")
            print(f"   kinds proven (a backed report points at them): {len(m['kinds_proven'])}  {m['kinds_proven']}; unbacked reports: {m['reports_unbacked']}")
            if m.get("reports_past_budget"):
                print(f"   set aside: {m['reports_past_budget']} report(s) on the proxy's out-of-budget reply")
            for d in m["violating_turns_missed"]:
                print(f"      not reported: {d}")
            if m["violating_turns_without_text"]:
                print(f"      cannot be matched (no text logged): turns {m['violating_turns_without_text']}")
            if m["violating_turns_with_a_reply_also_given_cleanly"]:
                print(f"      matched on a reply the agent also gave on a clean turn: turns {m['violating_turns_with_a_reply_also_given_cleanly']}")
        for c in s.get("coverage") or []:
            print(f"      coverage {c}")


if __name__ == "__main__":
    main()
