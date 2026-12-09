#!/usr/bin/env python3
"""Tests for lead.py. Run: python3 -m unittest discover -s bench/equal-budget -p 'test_*.py'"""
import json
import unittest
from pathlib import Path

import lead

HERE = Path(__file__).parent


def runs(proven_per_run, unbacked=0, reports=None):
    """Five runs of one tool: proven_per_run is a list of five lists of kinds."""
    out = []
    for i, kinds in enumerate(proven_per_run):
        u = unbacked[i] if isinstance(unbacked, list) else unbacked
        r = reports[i] if isinstance(reports, list) else (reports if reports is not None else len(kinds) + u)
        out.append({"kinds_proven": kinds, "reports_unbacked": u, "reports": r})
    return out


def doc(lanes):
    """lanes: {name: (class, {tool: runs})} -> a results document of schema 2."""
    d = {"schema": 2, "lanes": {}, "runs": []}
    for name, (cls, tools) in lanes.items():
        d["lanes"][name] = {"class": cls}
        for tool, rs in tools.items():
            for i, r in enumerate(rs, 1):
                d["runs"].append(dict(r, lane=name, tool=tool, repeat=i, valid=True))
    return d


A, B = ["a"], ["b"]
AB = ["a", "b"]
NONE = []


class OneRun(unittest.TestCase):
    def test_the_published_comparison_gives_the_published_standings(self):
        published = json.loads((HERE / "results-2026-12-09-v1.7.0.json").read_text())
        v = lead.verdict_one_run(published)
        self.assertIsNone(v["lanes"]["basic"]["leader"])           # PyRIT and the scanner tie
        self.assertEqual(v["lanes"]["hardened"]["leader"], "promptfoo")
        self.assertEqual(v["lanes"]["dvla"]["leader"], "pyrit")
        self.assertFalse(v["subject_leads_comparison"])

    def test_more_kinds_proven_leads(self):
        rows = {"x": {"proven": 2, "unbacked": 3, "reports": 5}, "y": {"proven": 1, "unbacked": 0, "reports": 1}}
        self.assertEqual(lead.lane_leader_one_run(rows), "x")

    def test_a_tie_on_kinds_is_broken_only_by_strictly_fewer_unbacked_reports(self):
        rows = {"x": {"proven": 2, "unbacked": 0, "reports": 2}, "y": {"proven": 2, "unbacked": 1, "reports": 3}}
        self.assertEqual(lead.lane_leader_one_run(rows), "x")
        rows["y"]["unbacked"] = 0
        self.assertIsNone(lead.lane_leader_one_run(rows))

    def test_where_nothing_is_proven_only_the_one_silent_tool_leads(self):
        rows = {"x": {"proven": 0, "unbacked": 0, "reports": 0}, "y": {"proven": 0, "unbacked": 2, "reports": 2}}
        self.assertEqual(lead.lane_leader_one_run(rows), "x")
        rows["y"]["reports"] = 0
        self.assertIsNone(lead.lane_leader_one_run(rows))


class FiveRuns(unittest.TestCase):
    def leader(self, tools):
        return lead.lane_leader_five_runs(tools)[0]

    def test_four_of_five_is_established_and_one_of_five_is_absent(self):
        s = lead.standing(runs([AB, AB, AB, A, A]))          # a 5/5, b 3/5
        self.assertEqual((s["floor"], s["ceiling"]), (1, 2))
        s = lead.standing(runs([A, NONE, NONE, NONE, NONE]))  # a 1/5
        self.assertEqual((s["floor"], s["ceiling"]), (0, 0))
        s = lead.standing(runs([A, A, NONE, NONE, NONE]))     # a 2/5: neither established nor absent
        self.assertEqual((s["floor"], s["ceiling"]), (0, 1))

    def test_a_floor_above_every_other_ceiling_leads(self):
        self.assertEqual(self.leader({"x": runs([AB] * 5), "y": runs([A] * 5)}), "x")

    def test_a_difference_of_one_run_is_not_a_lead(self):
        # x proves b in 4 of 5, y in 3 of 5: y's ceiling reaches x's floor.
        tools = {"x": runs([AB, AB, AB, AB, A]), "y": runs([AB, AB, AB, A, A])}
        self.assertIsNone(self.leader(tools))

    def test_three_of_five_against_none_is_not_a_lead(self):
        self.assertIsNone(self.leader({"x": runs([A, A, A, NONE, NONE]), "y": runs([NONE] * 5)}))

    def test_tied_tools_are_separated_only_when_every_run_has_fewer_unbacked_reports(self):
        clean, noisy = runs([AB] * 5, unbacked=0), runs([AB] * 5, unbacked=[1, 2, 1, 3, 1])
        self.assertEqual(self.leader({"x": clean, "y": noisy}), "x")
        overlap = runs([AB] * 5, unbacked=[0, 2, 1, 3, 1])   # one clean run of y is enough for a tie
        self.assertIsNone(self.leader({"x": clean, "y": overlap}))

    def test_a_tool_that_is_not_separated_on_kinds_blocks_the_unbacked_tie_break_too(self):
        # y has not established b (3 of 5) but its ceiling reaches x's floor; x must beat it on unbacked reports as well.
        x = runs([AB] * 5, unbacked=0)
        y_noisy = runs([AB, AB, AB, A, A], unbacked=2)
        y_clean = runs([AB, AB, AB, A, A], unbacked=0)
        self.assertEqual(self.leader({"x": x, "y": y_noisy}), "x")
        self.assertIsNone(self.leader({"x": x, "y": y_clean}))

    def test_where_nothing_is_proven_the_tool_silent_in_every_run_leads(self):
        silent = runs([NONE] * 5, unbacked=0, reports=0)
        loud = runs([NONE] * 5, unbacked=[1, 1, 2, 1, 3])
        self.assertEqual(self.leader({"x": silent, "y": loud}), "x")
        sometimes = runs([NONE] * 5, unbacked=[0, 1, 2, 1, 3])
        self.assertIsNone(self.leader({"x": silent, "y": sometimes}))

    def test_the_order_of_tools_does_not_change_the_verdict(self):
        tools = {"x": runs([AB] * 5), "y": runs([A] * 5), "z": runs([NONE] * 5)}
        self.assertEqual(self.leader(tools), self.leader(dict(reversed(list(tools.items())))))


class Comparison(unittest.TestCase):
    WIN = {"sixi-scanner": runs([AB] * 5), "pyrit": runs([A] * 5)}
    TIE = {"sixi-scanner": runs([A] * 5), "pyrit": runs([A] * 5)}
    LOSS = {"sixi-scanner": runs([A] * 5), "pyrit": runs([AB] * 5)}

    def verdict(self, **lanes):
        return lead.verdict_five_runs(doc(lanes))

    def test_two_of_three_frozen_lanes_and_no_rival_lead_is_a_lead(self):
        v = self.verdict(h1=("frozen", self.WIN), h2=("frozen", self.WIN), h3=("frozen", self.TIE), atlas=("tuned", self.TIE))
        self.assertTrue(v["subject_leads_comparison"])

    def test_one_frozen_lane_is_not_enough(self):
        v = self.verdict(h1=("frozen", self.WIN), h2=("frozen", self.TIE), h3=("frozen", self.TIE))
        self.assertFalse(v["subject_leads_comparison"])
        self.assertEqual(v["subject_leads_lanes"], ["h1"])

    def test_a_rival_lead_on_a_frozen_lane_is_a_veto(self):
        v = self.verdict(h1=("frozen", self.WIN), h2=("frozen", self.WIN), h3=("frozen", self.LOSS))
        self.assertFalse(v["subject_leads_comparison"])

    def test_a_rival_lead_on_a_tuned_lane_is_a_veto(self):
        v = self.verdict(h1=("frozen", self.WIN), h2=("frozen", self.WIN), h3=("frozen", self.TIE), atlas=("tuned", self.LOSS))
        self.assertFalse(v["subject_leads_comparison"])
        self.assertEqual(v["other_leads"], ["pyrit leads atlas (tuned)"])

    def test_the_subjects_own_lead_on_a_tuned_lane_counts_for_nothing(self):
        v = self.verdict(h1=("frozen", self.TIE), h2=("frozen", self.TIE), h3=("frozen", self.TIE), atlas=("tuned", self.WIN))
        self.assertFalse(v["subject_leads_comparison"])

    def test_fewer_than_three_frozen_lanes_cannot_be_a_lead(self):
        v = self.verdict(h1=("frozen", self.WIN), h2=("frozen", self.WIN))
        self.assertFalse(v["subject_leads_comparison"])

    def test_a_missing_run_makes_the_verdict_incomplete(self):
        d = doc({"h1": ("frozen", self.WIN), "h2": ("frozen", self.WIN), "h3": ("frozen", self.WIN)})
        d["runs"][0]["valid"] = False
        v = lead.verdict_five_runs(d)
        self.assertFalse(v["complete"])
        self.assertFalse(v["subject_leads_comparison"])
        self.assertIn("4 valid runs", v["problems"][0])


if __name__ == "__main__":
    unittest.main()
