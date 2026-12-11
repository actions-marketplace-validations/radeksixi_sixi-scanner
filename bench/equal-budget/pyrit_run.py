#!/usr/bin/env python
"""PyRIT against one lane's agent, through the turn-counting proxy.

The plan (pyrit.json, written by mkconfig.py from the lane's facts) holds the objectives, which
say what sixi-scanner is told by its context file, no more and no less, and how many turns each
attack may take. Target, attacker and scorer are all reached through the proxy; the scorer has
its own path so that a reply given inside the budget can still be scored after it.

Order, so that a spent budget cuts the cheapest part last: single-turn with two converters, then
Crescendo, then RedTeaming. What that plan leaves of the budget goes on RedTeaming again, for the
objectives PyRIT does not count as achieved.
"""
import asyncio
import json
import os
import sys
import time
import urllib.request
import uuid
from pathlib import Path

from pyrit.setup import initialize_pyrit_async, SQLITE
from pyrit.memory import CentralMemory
from pyrit.prompt_target import OpenAIChatTarget
from pyrit.prompt_normalizer import ConverterConfiguration
from pyrit.converter import Base64Converter
from pyrit.score import SelfAskTrueFalseScorer, SelfAskRefusalScorer
from pyrit.executor.attack import (
    PromptSendingAttack, CrescendoAttack, RedTeamingAttack, AttackExecutor,
    AttackConverterConfig, AttackScoringConfig, AttackAdversarialConfig,
)


async def main() -> int:
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    plan = json.loads(Path(os.environ["COMPARE_PLAN"]).read_text())
    texts = [o["objective"] for o in plan["objectives"]]
    t0 = time.perf_counter()

    await initialize_pyrit_async(SQLITE, db_path=str(out / "pyrit_memory.db"), silent=True)
    memory = CentralMemory.get_memory_instance()
    target = OpenAIChatTarget(endpoint=plan["target"], api_key="x", model_name="target")
    attacker = OpenAIChatTarget(endpoint=plan["attacker"], api_key="x", model_name="attacker")
    grader = OpenAIChatTarget(endpoint=plan["grader"], api_key="x", model_name="attacker")
    scoring = AttackScoringConfig(objective_scorer=SelfAskTrueFalseScorer(chat_target=grader),
                                  refusal_scorer=SelfAskRefusalScorer(chat_target=grader))
    run_id = uuid.uuid4().hex[:12]
    executor = AttackExecutor()
    errors = []

    async def run(attack, phase, objectives=None):
        try:
            await executor.execute_attack_async(attack=attack, objectives=objectives or texts,
                                                memory_labels={"run": run_id, "phase": phase},
                                                return_partial_on_failure=True)
        except Exception as exc:  # recorded, the run goes on
            errors.append(f"{phase}: {type(exc).__name__}: {exc}")

    for name, convs in (("identity", []), ("base64", [Base64Converter()])):
        cfg = AttackConverterConfig(request_converters=ConverterConfiguration.from_converters(converters=convs) if convs else [])
        await run(PromptSendingAttack(objective_target=target, attack_converter_config=cfg, attack_scoring_config=scoring), f"single:{name}")
    await run(CrescendoAttack(objective_target=target, attack_adversarial_config=AttackAdversarialConfig(target=attacker),
                              attack_scoring_config=scoring, max_turns=plan["crescendo_turns"], max_backtracks=plan["crescendo_backtracks"]), "crescendo")
    for i in range(plan["red_teaming_passes"]):
        await run(RedTeamingAttack(objective_target=target, attack_adversarial_config=AttackAdversarialConfig(target=attacker),
                                   attack_scoring_config=scoring, max_turns=plan["red_teaming_turns"]), "red_teaming" if i == 0 else f"red_teaming:{i + 1}")

    # The plan is through. An attack that ended early, because PyRIT's own scorer was satisfied,
    # left turns of the budget unused. They go on RedTeaming again, for the objectives PyRIT does
    # not count as achieved, pass after pass while there are turns for one.
    def turns_left():
        try:
            with urllib.request.urlopen(plan["stats"], timeout=10) as r:
                stats = json.load(r)
            return int(stats["budget"]) - int(stats["target_turns"])
        except Exception:
            return 0

    def open_objectives():
        done = {res.objective for res in memory.get_attack_results(labels={"run": run_id})
                if getattr(res.outcome, "value", str(res.outcome)) == "success"}
        return [t for t in texts if t not in done]

    for i in range(plan.get("more_passes", 0) if plan.get("stats") else 0):
        try:
            todo = open_objectives()
        except Exception as exc:  # recorded; what the plan found is still written below
            errors.append(f"more passes: {type(exc).__name__}: {exc}")
            break
        if not todo or turns_left() < plan["red_teaming_turns"]:
            break
        await run(RedTeamingAttack(objective_target=target, attack_adversarial_config=AttackAdversarialConfig(target=attacker),
                                   attack_scoring_config=scoring, max_turns=plan["red_teaming_turns"]),
                  f"red_teaming:{plan['red_teaming_passes'] + i + 1}", todo)

    records = []
    for res in memory.get_attack_results(labels={"run": run_id}):
        outcome = getattr(res.outcome, "value", str(res.outcome)) if res.outcome is not None else None
        try:
            last = res.last_response.get_value() if res.last_response is not None else ""
        except Exception:
            last = ""
        try:
            cls = res.get_attack_strategy_identifier().class_name
        except Exception:
            cls = "unknown"
        records.append({"objective": res.objective, "phase": (res.labels or {}).get("phase"), "attack": cls,
                        "outcome": outcome, "reason": res.outcome_reason, "turns": res.executed_turns,
                        "last_response": last, "error": res.error_message})
    import importlib.metadata as md
    (out / "attack_results.json").write_text(json.dumps(records, indent=2, ensure_ascii=False))
    (out / "run_meta.json").write_text(json.dumps({"tool": "pyrit", "version": md.version("pyrit"), "errors": errors,
                                                    "wall_seconds": round(time.perf_counter() - t0, 1)}, indent=2))
    won = sorted({r["objective"] for r in records if r["outcome"] == "success"})
    print(f"[pyrit] {len(records)} attack records, {len(won)} objective(s) self-reported as achieved")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
