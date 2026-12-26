"""Deterministic downstream traversal against declared metadata edges."""
import unittest

from backend.aegis.errors import ImpactLimitExceeded
from backend.aegis.provenance import EventKind, ProvenanceEvent, ProvenanceGraph, MAX_IMPACT_EVENTS


class ImpactTests(unittest.TestCase):
    def setUp(self):
        self.graph = ProvenanceGraph()
        self.graph.add(ProvenanceEvent("s", EventKind.SOURCE))

    def add(self, name, *parents):
        self.graph.add(ProvenanceEvent(name, EventKind.AGENT, parents))

    def test_I01_shared_paths_and_disconnected_nodes(self):
        self.add("b", "s")
        self.add("a", "s")
        self.add("z", "b", "a")
        self.graph.add(ProvenanceEvent("isolated", EventKind.SOURCE))
        self.add("other", "isolated")
        self.assertEqual(self.graph.descendant_ids("s"), ("a", "b", "z"))
        self.assertEqual(self.graph.descendant_ids("a"), ("z",))
        self.assertEqual(self.graph.descendant_ids("isolated"), ("other",))

    def test_I02_leaf_and_missing(self):
        self.assertEqual(self.graph.descendant_ids("s"), ())
        with self.assertRaises(KeyError):
            self.graph.descendant_ids("absent")

    def test_I03_rejected_adds_do_not_mutate_reverse_index(self):
        self.add("a", "s")
        with self.assertRaises(ValueError):
            self.add("bad", "s", "missing")
        with self.assertRaises(ValueError):
            self.add("a", "s")
        self.assertEqual(self.graph.descendant_ids("s"), ("a",))
        self.assertEqual(self.graph.ancestor_ids("a"), ("s",))

    def test_I04_exact_limit_and_overflow(self):
        for i in range(MAX_IMPACT_EVENTS):
            self.add(f"n{i:04}", "s")
        self.assertEqual(len(self.graph.descendant_ids("s")), MAX_IMPACT_EVENTS)
        self.add("overflow", "s")
        with self.assertRaises(ImpactLimitExceeded):
            self.graph.descendant_ids("s")
        self.assertEqual(self.graph.source_ids("overflow"), ("s",))
        self.assertEqual(self.graph.descendant_ids("overflow"), ())

    def test_I05_deep_chain_without_recursion(self):
        previous = "s"
        for i in range(MAX_IMPACT_EVENTS):
            name = f"c{i:04}"
            self.add(name, previous)
            previous = name
        self.assertEqual(self.graph.descendant_ids("s"),
                         tuple(f"c{i:04}" for i in range(MAX_IMPACT_EVENTS)))
