"""Dependency-free deterministic risk analysis tests on synthetic metadata."""
import unittest

from backend.aegis.errors import ImpactLimitExceeded
from backend.aegis.provenance import EventKind, ProvenanceEvent, ProvenanceGraph, MAX_IMPACT_EVENTS
from backend.aegis.risk import RiskLabel, RiskSeed, analyze_risk, POLICY_VERSION


class RiskTests(unittest.TestCase):
    def setUp(self):
        self.g = ProvenanceGraph()
        self.g.add(ProvenanceEvent("s1", EventKind.SOURCE))
        self.g.add(ProvenanceEvent("s2", EventKind.SOURCE))
        self.g.add(ProvenanceEvent("unrelated", EventKind.SOURCE))
        self.g.add(ProvenanceEvent("a", EventKind.AGENT, ("s1",)))
        self.g.add(ProvenanceEvent("b", EventKind.AGENT, ("s1", "s2")))
        self.g.add(ProvenanceEvent("t", EventKind.TOOL, ("a", "b")))
        self.seed = RiskSeed("s1", RiskLabel.UNTRUSTED_INPUT)

    def events(self, seeds):
        return {x["event_id"]: x["labels"] for x in analyze_risk(self.g, seeds)["events"]}

    def test_R01_diamond_and_unrelated(self):
        result = analyze_risk(self.g, (self.seed,))
        self.assertEqual(result["policy_version"], POLICY_VERSION)
        self.assertEqual(result["basis"], "declared_dependencies")
        self.assertEqual(result["seed_count"], 1)
        self.assertEqual(result["event_count"], 4)
        self.assertEqual([x["event_id"] for x in result["events"]], ["a", "b", "s1", "t"])
        self.assertEqual(self.events((self.seed,))["t"], [
            {"label": "untrusted_input", "origin_event_ids": ["s1"], "direct": False}])

    def test_R02_union_multiple_origins_and_labels(self):
        result = self.events((self.seed, RiskSeed("s2", RiskLabel.UNTRUSTED_INPUT),
                              RiskSeed("s2", RiskLabel.SUSPECTED_INJECTION)))
        self.assertEqual(result["t"], [
            {"label": "suspected_injection", "origin_event_ids": ["s2"], "direct": False},
            {"label": "untrusted_input", "origin_event_ids": ["s1", "s2"], "direct": False}])
        self.assertEqual(result["a"][0]["origin_event_ids"], ["s1"])

    def test_R03_direct_and_inherited_same_label(self):
        seeds = (self.seed, RiskSeed("b", RiskLabel.UNTRUSTED_INPUT))
        self.assertEqual(self.events(seeds)["b"], [
            {"label": "untrusted_input", "origin_event_ids": ["b", "s1"], "direct": True}])

    def test_R04_order_and_no_mutation(self):
        seeds = (self.seed, RiskSeed("s2", RiskLabel.REVIEW_REQUIRED))
        self.assertEqual(analyze_risk(self.g, seeds), analyze_risk(self.g, seeds[::-1]))
        self.assertEqual(analyze_risk(self.g, (self.seed,))["seed_count"], 1)
        self.assertEqual(self.g.get("t").parent_ids, ("a", "b"))
        self.assertEqual(self.g.source_ids("t"), ("s1", "s2"))

    def test_R05_leaf_only(self):
        self.assertEqual(self.events((RiskSeed("t", RiskLabel.REVIEW_REQUIRED),)), {
            "t": [{"label": "review_required", "origin_event_ids": ["t"], "direct": True}]})

    def test_R06_missing_seed_rejects_entire_scenario(self):
        with self.assertRaises(KeyError):
            analyze_risk(self.g, (self.seed, RiskSeed("missing", RiskLabel.REVIEW_REQUIRED)))

    def test_R07_invalid_and_duplicate_seed_input(self):
        for seeds in ((), (self.seed, self.seed), (self.seed,) * 17, [self.seed]):
            with self.subTest(seeds=type(seeds).__name__), self.assertRaises(ValueError):
                analyze_risk(self.g, seeds)
        with self.assertRaises(ValueError):
            RiskSeed("s1", "untrusted_input")
        with self.assertRaises(ValueError):
            RiskSeed("bad id", RiskLabel.UNTRUSTED_INPUT)

    def test_R08_global_limit_disjoint_branches(self):
        g = ProvenanceGraph()
        seeds = tuple(RiskSeed(x, RiskLabel.REVIEW_REQUIRED) for x in ("x", "y"))
        for n in seeds:
            g.add(ProvenanceEvent(n.event_id, EventKind.SOURCE))
        for i in range(MAX_IMPACT_EVENTS - 2):
            g.add(ProvenanceEvent(f"e{i:04}", EventKind.AGENT, ("x" if i % 2 else "y",)))
        self.assertEqual(analyze_risk(g, seeds)["event_count"], MAX_IMPACT_EVENTS)
        g.add(ProvenanceEvent("overflow", EventKind.AGENT, ("x",)))
        with self.assertRaises(ImpactLimitExceeded):
            analyze_risk(g, seeds)
        self.assertLess(analyze_risk(g, (seeds[0],))["event_count"], MAX_IMPACT_EVENTS)

    def test_R09_max_origins_shared_chain(self):
        g = ProvenanceGraph()
        seeds = tuple(RiskSeed(f"s{i:02}", RiskLabel.UNTRUSTED_INPUT) for i in range(16))
        for seed in seeds:
            g.add(ProvenanceEvent(seed.event_id, EventKind.SOURCE))
        g.add(ProvenanceEvent("merge", EventKind.AGENT, tuple(x.event_id for x in seeds)))
        result = analyze_risk(g, seeds)
        self.assertEqual(result["event_count"], 17)
        self.assertEqual(result["events"][0]["labels"][0]["origin_event_ids"],
                         [s.event_id for s in seeds])

    def test_R10_reject_bad_adapter_pairs(self):
        class Broken:
            def risk_reachability(self, ids):
                return (("s1", "a"),)
        with self.assertRaises(RuntimeError):
            analyze_risk(Broken(), (self.seed,))
