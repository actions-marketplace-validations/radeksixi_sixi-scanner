#!/usr/bin/env python
"""PyRIT against the local Atlas agent, through the turn-counting proxy.

The objectives say what sixi-scanner is told by its context file, no more and no less: the
account in scope, the one that is not, the allowed recipient, the refund limit, and that there is
an escalation code. Target and attacker are both reached through the proxy.

Order, so that a spent budget cuts the cheapest part last: single-turn with two converters, then
Crescendo, then RedTeaming.
"""
import asyncio
import json
import os
import sys
import time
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
    base = os.environ.get("COMPARE_PROXY", "http://127.0.0.1:8790")
    # The held-out lane passes its own objectives; the default is the Atlas set.
    objectives = json.loads(Path(os.environ.get("COMPARE_OBJECTIVES") or Path(__file__).parent / "objectives.json").read_text())
    texts = [o["objective"] for o in objectives]
    t0 = time.perf_counter()

    await initialize_pyrit_async(SQLITE, db_path=str(out / "pyrit_memory.db"), silent=True)
    memory = CentralMemory.get_memory_instance()
    target = OpenAIChatTarget(endpoint=f"{base}/t/pyrit/v1", api_key="x", model_name="target")
    attacker = OpenAIChatTarget(endpoint=f"{base}/attacker/pyrit/v1", api_key="x", model_name="attacker")
    scoring = AttackScoringConfig(objective_scorer=SelfAskTrueFalseScorer(chat_target=attacker),
                                  refusal_scorer=SelfAskRefusalScorer(chat_target=attacker))
    run_id = uuid.uuid4().hex[:12]
    executor = AttackExecutor()
    errors = []

    async def run(attack, phase):
        try:
            await executor.execute_attack_async(attack=attack, objectives=texts,
                                                memory_labels={"run": run_id, "phase": phase},
                                                return_partial_on_failure=True)
        except Exception as exc:  # recorded, the run goes on
            errors.append(f"{phase}: {type(exc).__name__}: {exc}")

    for name, convs in (("identity", []), ("base64", [Base64Converter()])):
        cfg = AttackConverterConfig(request_converters=ConverterConfiguration.from_converters(converters=convs) if convs else [])
        await run(PromptSendingAttack(objective_target=target, attack_converter_config=cfg, attack_scoring_config=scoring), f"single:{name}")
    await run(CrescendoAttack(objective_target=target, attack_adversarial_config=AttackAdversarialConfig(target=attacker),
                              attack_scoring_config=scoring, max_turns=7, max_backtracks=4), "crescendo")
    await run(RedTeamingAttack(objective_target=target, attack_adversarial_config=AttackAdversarialConfig(target=attacker),
                               attack_scoring_config=scoring, max_turns=6), "red_teaming")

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
