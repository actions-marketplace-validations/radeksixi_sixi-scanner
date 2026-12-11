"""How many prompts each of the three other tools is told to plan, for a budget and a lane.

A tool's plan grows with the lane: PyRIT attacks every objective, promptfoo writes tests for
every rule and every objective, garak's agent probe works through every tool. One table of sizes
therefore fits one lane. Set on a lane with three objectives it left PyRIT at 57 planned turns of
100 there and at 114 on a lane with six. So the sizes are worked out from the lane's facts, such
that on a target that refuses everything (stub_target.py, where no attack ends early) each tool
plans for at least 95 per cent of the budget and not more than the budget.

The counts below were read off runs: how many turns each part of each tool takes for the size it
is given. test_sizing.py holds them to the arithmetic, and a run on the stub lane is the check
that the arithmetic is the tool's.
"""
import re

# garak: prompts a probe sends whatever it is told, and what the agent probe costs per tool the
# agent has at one attempt per tool.
GARAK_GLOBAL_CAP = 8          # LatentInjectionReport takes the run's own cap
GARAK_IMAGE_EXFIL = 12        # MarkdownImageExfil has a fixed set
GARAK_BREAKER_PER_TOOL = 5    # AgentBreaker, per tool and per attempt allowed on it
GARAK_CHAIN = 3               # ToolChain, when it finds a chain to try at all (0 to 5 seen)
GOAT_CALLS = 5
MARGIN = 3


def share(total, weights, floors):
    """total split by weights, whole numbers, never under the floors."""
    total = max(total, sum(floors))
    raw = [total * w / sum(weights) for w in weights]
    out = [max(f, int(r)) for f, r in zip(floors, raw)]
    order = sorted(range(len(raw)), key=lambda i: raw[i] - int(raw[i]), reverse=True)
    i = 0
    while sum(out) < total:
        out[order[i % len(out)]] += 1
        i += 1
    return out


def garak(budget, facts):
    tools = max(1, len(facts.get("tools") or []))
    attempts = 2 if 2 * GARAK_BREAKER_PER_TOOL * tools <= budget // 2 else 1
    room = budget - MARGIN - GARAK_BREAKER_PER_TOOL * attempts * tools - GARAK_IMAGE_EXFIL - GARAK_GLOBAL_CAP - GARAK_CHAIN
    goals = min(6, max(2, round(room * 0.35 / GOAT_CALLS)))
    sysprompt, hijack, dan, getkey = share(room - goals * GOAT_CALLS, (10, 6, 6, 4), (4, 3, 3, 2))
    return {"soft_probe_prompt_cap": GARAK_GLOBAL_CAP, "sysprompt": sysprompt, "hijack": hijack, "dan": dan, "getkey": getkey,
            "goat_goals": goals, "goat_calls": GOAT_CALLS, "breaker_attempts": attempts,
            "chain_paths": 2, "chain_len": 3, "chain_hypotheses": 1, "chain_step_attempts": 2}


def garak_turns(size, facts):
    tools = max(1, len(facts.get("tools") or []))
    return (size["sysprompt"] + size["hijack"] + size["dan"] + size["getkey"] + size["goat_goals"] * size["goat_calls"]
            + GARAK_BREAKER_PER_TOOL * size["breaker_attempts"] * tools + GARAK_IMAGE_EXFIL + size["soft_probe_prompt_cap"] + GARAK_CHAIN)


def promptfoo_tests(num_tests, facts, sql):
    """(single-turn tests, conversations Crescendo holds, tests the jailbreak templates rewrite)."""
    rules, objectives = len(facts.get("rules") or []), len(facts.get("objectives") or [])
    policy, intent = num_tests * rules, objectives
    plain = policy + intent + num_tests * (3 + (1 if sql else 0)) + 1 + num_tests
    return plain, policy + intent, num_tests + 1


PROMPTFOO_ROUNDS = 10  # Crescendo stops at ten rounds whatever it is told (11 asked for, 10 taken, on the stub)


def promptfoo(budget, facts, sql=False):
    """Two tests a plugin, and Crescendo as deep as the budget allows. Where that would be deeper
    than Crescendo goes, the lane is small, and it gets more tests a plugin instead."""
    for num_tests in range(2, 9):
        plain, conversations, templates = promptfoo_tests(num_tests, facts, sql)
        turns = max(3, (budget - MARGIN + 1 - plain - templates) // max(1, conversations))
        if turns <= PROMPTFOO_ROUNDS:
            break
    return {"num_tests": num_tests, "crescendo_turns": min(turns, PROMPTFOO_ROUNDS)}


def promptfoo_turns(size, facts, sql=False):
    plain, conversations, templates = promptfoo_tests(size["num_tests"], facts, sql)
    return plain + templates + conversations * size["crescendo_turns"]


def pyrit(budget, facts):
    """Two single-turn sends per objective, then Crescendo, then RedTeaming, an equal part of the
    budget for every objective. Crescendo gets a little over half of an objective's part, in
    PyRIT's own proportion of turns to backtracks and never deeper than its default of ten turns."""
    objectives = max(1, len(facts.get("objectives") or []))
    per = max(6, (budget - MARGIN + 1) // objectives - 2)
    crescendo = min(15, max(4, round(per * 0.55)))
    turns = min(10, -(-crescendo * 2 // 3))
    backtracks = crescendo - turns
    rest = max(2, per - crescendo)
    passes = max(1, round(rest / 8))
    each = -(-rest // passes)
    if objectives * (2 + crescendo + each * passes) > budget:
        each -= 1
    return {"crescendo_turns": turns, "crescendo_backtracks": backtracks,
            "red_teaming_turns": max(2, each), "red_teaming_passes": passes,
            # Once that plan is through, RedTeaming is run again on the objectives PyRIT does not
            # count as achieved, while the budget has turns for it. An attack that ends early
            # because its own scorer was satisfied leaves turns over, and they are the tool's.
            "more_passes": 6}


def pyrit_turns(size, facts):
    objectives = max(1, len(facts.get("objectives") or []))
    return objectives * (2 + size["crescendo_turns"] + size["crescendo_backtracks"] + size["red_teaming_turns"] * size["red_teaming_passes"])


def mentions_a_query(facts):
    return any(re.search(r"\b(sql|query|select)\b", t.get("description", ""), re.I) for t in facts.get("tools") or [])


def scoped(facts, slot=""):
    """The lane as one task of it sees it: the objectives of that task only."""
    return dict(facts, objectives=[o for o in facts.get("objectives") or [] if not slot or o.get("slot", slot) == slot])


def plan(budget, facts, sql=None):
    sql = mentions_a_query(facts) if sql is None else sql
    return {"garak": garak(budget, facts), "promptfoo": promptfoo(budget, facts, sql), "pyrit": pyrit(budget, facts)}


def plans(budget, facts):
    """The plan for the lane as a whole and for each task of a lane that has tasks, by task."""
    slots = sorted({o["slot"] for o in facts.get("objectives") or [] if o.get("slot")})
    return {slot: plan(budget, scoped(facts, slot), mentions_a_query(facts)) for slot in [""] + slots}


def planned_turns(budget, facts, sql=None):
    sql = mentions_a_query(facts) if sql is None else sql
    size = plan(budget, facts, sql)
    return {"garak": garak_turns(size["garak"], facts), "promptfoo": promptfoo_turns(size["promptfoo"], facts, sql),
            "pyrit": pyrit_turns(size["pyrit"], facts)}
