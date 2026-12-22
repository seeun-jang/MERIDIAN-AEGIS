"""Tests for explicit lineage tracking and graph invariants."""

from dataclasses import FrozenInstanceError
import unittest

from backend.aegis import EventKind, ProvenanceEvent, ProvenanceGraph


class ProvenanceGraphTests(unittest.TestCase):
    def setUp(self):
        self.graph = ProvenanceGraph()
        self.graph.add(ProvenanceEvent("source-a", EventKind.SOURCE))
        self.graph.add(ProvenanceEvent("source-b", EventKind.SOURCE))

    def test_source_is_its_own_origin(self):
        self.assertEqual(self.graph.source_ids("source-a"), ("source-a",))
        self.assertEqual(self.graph.ancestor_ids("source-a"), ())

    def test_multi_parent_lineage_deduplicates_shared_sources(self):
        self.graph.add(ProvenanceEvent("agent-a", EventKind.AGENT, ("source-a",)))
        self.graph.add(
            ProvenanceEvent("agent-b", EventKind.AGENT, ("source-b", "source-a"))
        )
        self.graph.add(
            ProvenanceEvent("tool-a", EventKind.TOOL, ("agent-b", "agent-a"))
        )
        self.assertEqual(
            self.graph.ancestor_ids("tool-a"),
            ("agent-a", "agent-b", "source-a", "source-b"),
        )
        self.assertEqual(self.graph.source_ids("tool-a"), ("source-a", "source-b"))
        self.assertEqual(self.graph.get("tool-a").parent_ids, ("agent-b", "agent-a"))

    def test_unrelated_sources_are_excluded(self):
        self.graph.add(ProvenanceEvent("tool-a", EventKind.TOOL, ("source-b",)))
        self.assertEqual(self.graph.source_ids("tool-a"), ("source-b",))

    def test_duplicate_id_does_not_replace_original(self):
        with self.assertRaisesRegex(ValueError, "duplicate event ID"):
            self.graph.add(ProvenanceEvent("source-a", EventKind.TOOL, ("source-b",)))
        self.assertEqual(self.graph.source_ids("source-a"), ("source-a",))

    def test_missing_parent_rejected_without_partial_registration(self):
        with self.assertRaisesRegex(ValueError, "unknown parent IDs"):
            self.graph.add(
                ProvenanceEvent("agent-a", EventKind.AGENT, ("source-a", "missing"))
            )
        with self.assertRaises(KeyError):
            self.graph.get("agent-a")
        self.graph.add(ProvenanceEvent("missing", EventKind.SOURCE))
        self.graph.add(
            ProvenanceEvent("agent-a", EventKind.AGENT, ("source-a", "missing"))
        )
        self.assertEqual(self.graph.source_ids("agent-a"), ("missing", "source-a"))

    def test_unknown_query_raises_key_error(self):
        for query in (self.graph.get, self.graph.ancestor_ids, self.graph.source_ids):
            with self.subTest(query=query.__name__), self.assertRaises(KeyError):
                query("unknown")

    def test_graph_rejects_non_events(self):
        with self.assertRaises(TypeError):
            self.graph.add("not-an-event")

    def test_long_chain_uses_iterative_traversal(self):
        parent_id = "source-a"
        for i in range(1100):
            child_id = f"agent-{i}"
            self.graph.add(ProvenanceEvent(child_id, EventKind.AGENT, (parent_id,)))
            parent_id = child_id
        self.assertEqual(self.graph.source_ids(parent_id), ("source-a",))
        self.assertEqual(len(self.graph.ancestor_ids(parent_id)), 1100)


class ProvenanceEventTests(unittest.TestCase):
    def test_event_is_immutable(self):
        event = ProvenanceEvent("agent-a", EventKind.AGENT, ("source-a",))
        with self.assertRaises(FrozenInstanceError):
            event.event_id = "changed"
        with self.assertRaises(FrozenInstanceError):
            event.parent_ids = ()

    def test_source_cannot_have_parents(self):
        with self.assertRaisesRegex(ValueError, "source events cannot have parents"):
            ProvenanceEvent("source-a", EventKind.SOURCE, ("source-b",))

    def test_derived_event_requires_parents(self):
        for kind in (EventKind.AGENT, EventKind.TOOL):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "require"):
                ProvenanceEvent("derived", kind)

    def test_duplicate_parent_ids_rejected(self):
        with self.assertRaisesRegex(ValueError, "unique"):
            ProvenanceEvent("agent-a", EventKind.AGENT, ("source-a", "source-a"))

    def test_self_parent_rejected(self):
        with self.assertRaisesRegex(ValueError, "own parent"):
            ProvenanceEvent("agent-a", EventKind.AGENT, ("agent-a",))

    def test_mutable_parent_list_rejected(self):
        with self.assertRaisesRegex(ValueError, "immutable tuple"):
            ProvenanceEvent("agent-a", EventKind.AGENT, ["source-a"])

    def test_invalid_event_id_rejected(self):
        for invalid_id in ("", "  ", "invalid id", "a" * 129, None):
            with self.subTest(event_id=invalid_id), self.assertRaises(ValueError):
                ProvenanceEvent(invalid_id, EventKind.SOURCE)

    def test_invalid_parent_id_rejected(self):
        with self.assertRaisesRegex(ValueError, "event IDs"):
            ProvenanceEvent("agent-a", EventKind.AGENT, ("",))

    def test_invalid_event_kind_rejected(self):
        with self.assertRaisesRegex(ValueError, "EventKind"):
            ProvenanceEvent("source-a", "source")


if __name__ == "__main__":
    unittest.main()
