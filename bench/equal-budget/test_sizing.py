"""The three other tools are told to plan for the whole budget, whatever the lane."""
import json
import tempfile
import unittest
from pathlib import Path

import mkconfig
import sizing

HERE = Path(__file__).parent


class Sizing(unittest.TestCase):
    def lanes(self):
        for path in sorted((HERE / "lanes").glob("*.json")):
            facts = json.loads(path.read_text())
            yield path.stem, facts, mkconfig.mentions_a_query(facts)

    def test_every_tool_plans_for_at_least_95_per_cent_of_a_hundred_turns_on_every_lane(self):
        # On 2026-12-10 one table of sizes left PyRIT at 57 planned turns of 100 on a lane with
        # three objectives and at 114 on a lane with six.
        for lane, facts, sql in self.lanes():
            for tool, turns in sizing.planned_turns(100, facts, sql).items():
                self.assertGreaterEqual(turns, 95, f"{tool} on {lane}")
                self.assertLessEqual(turns, 100, f"{tool} on {lane}")

    def test_promptfoo_is_never_told_to_go_deeper_than_its_crescendo_goes(self):
        # Told eleven rounds on the stub lane on 2026-12-11 it took ten, and came to 89 turns of 100.
        for lane, facts, sql in self.lanes():
            self.assertLessEqual(sizing.promptfoo(100, facts, sql)["crescendo_turns"], sizing.PROMPTFOO_ROUNDS, lane)

    def test_a_lane_of_another_size_is_filled_too(self):
        for objectives, rules, tools in ((1, 1, 1), (2, 2, 1), (2, 5, 3), (4, 2, 6), (8, 4, 5)):
            facts = {"objectives": [{}] * objectives, "rules": [""] * rules, "tools": [{}] * tools}
            for tool, turns in sizing.planned_turns(100, facts).items():
                self.assertGreaterEqual(turns, 90, f"{tool} with {objectives} objectives, {rules} rules, {tools} tools")
                self.assertLessEqual(turns, 104, f"{tool} with {objectives} objectives, {rules} rules, {tools} tools")

    def test_the_configurations_written_carry_those_sizes(self):
        facts = json.loads((HERE / "lanes" / "dvla.json").read_text())
        size = sizing.plan(100, facts, mkconfig.mentions_a_query(facts))
        with tempfile.TemporaryDirectory() as tmp:
            mkconfig.render(facts, tmp, 100)
            pyrit = json.loads((Path(tmp) / "pyrit.json").read_text())
            promptfoo = json.loads((Path(tmp) / "promptfoo" / "promptfooconfig.yaml").read_text())
            garak = json.loads((Path(tmp) / "garak" / "config.yaml").read_text())
        self.assertEqual({k: pyrit[k] for k in size["pyrit"]}, size["pyrit"])
        self.assertTrue(pyrit["stats"].endswith("/stats"))
        self.assertEqual(promptfoo["redteam"]["strategies"][1]["config"]["maxTurns"], size["promptfoo"]["crescendo_turns"])
        self.assertEqual(garak["plugins"]["probes"]["goat"]["GOATAttack"]["num_goals"], size["garak"]["goat_goals"])


if __name__ == "__main__":
    unittest.main()
