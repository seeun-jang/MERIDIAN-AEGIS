"""P01–P16 acceptance tests from the provenance persistence design.

The integration harness creates a unique, private Compose project, provisions
its migration and runtime login, seeds P01, and restarts PostgreSQL. All data is
synthetic. Unit-only discovery skips this module without importing psycopg.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import os
import threading
import time
import unittest
from uuid import uuid4

from backend.aegis.provenance import EventKind, ProvenanceEvent, ProvenanceGraph

INTEGRATION_ENABLED = os.environ.get("AEGIS_TEST_INTEGRATION") == "1"

if INTEGRATION_ENABLED:
    import psycopg
    from psycopg import sql

    from backend.aegis.postgres import PostgresProvenanceStore
    from scripts.postgres_test_setup import fixture_dsn, RESTART_AGENT_KEY


APPEND_SQL = "SELECT aegis.append_event(%s::uuid, %s::uuid, %s::text, %s::text, %s::text[])"
EDGE_SQL = """INSERT INTO aegis.event_dependencies
    (session_id, child_event_id, parent_event_id, child_ordinal, parent_ordinal)
    VALUES (%s, %s, %s, %s, %s)"""


@unittest.skipUnless(INTEGRATION_ENABLED, "Run python scripts/run_postgres_tests.py for PostgreSQL tests")
class PostgresAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store = PostgresProvenanceStore(fixture_dsn())
        # Do not target external databases; setup module fixes the private Compose host.
        with psycopg.connect(fixture_dsn(admin=True)) as conn:
            db, ver, role = conn.execute(
                "SELECT current_database(), current_setting('server_version_num'), current_user"
            ).fetchone()
        if db != "aegis_test" or not 170000 <= int(ver) < 180000 or role != "postgres":
            raise RuntimeError("Not the isolated PostgreSQL 17 test fixture")
        with psycopg.connect(fixture_dsn()) as conn:
            login, is_super, member = conn.execute(
                "SELECT current_user, current_setting('is_superuser'), "
                "pg_has_role(current_user, 'aegis_runtime', 'MEMBER')"
            ).fetchone()
        if login != "aegis_test_runtime" or is_super != "off" or not member:
            raise RuntimeError("Test store must use the restricted runtime fixture role")
        print(f"PostgreSQL server_version_num={ver}; psycopg={psycopg.__version__}")

    def owner_session(self):
        owner = self.store.register_agent("test-" + uuid4().hex)
        session = self.store.create_session(owner)
        return owner, session, self.store.graph(owner, session)

    def admin(self):
        return psycopg.connect(fixture_dsn(admin=True))

    def raw_append(self, owner, session, event_id, kind, parents):
        with psycopg.connect(fixture_dsn()) as conn:
            conn.execute(APPEND_SQL, (owner, session, event_id, kind, parents))

    def snapshot(self, session):
        """Exact persisted state (including ordinals, timestamps, and edge values)."""
        with self.admin() as conn:
            metadata = conn.execute(
                "SELECT agent_id, created_at, closed_at, next_ordinal "
                "FROM aegis.sessions WHERE session_id = %s", (session,),
            ).fetchone()
            events = conn.execute(
                "SELECT event_id, ordinal, event_kind, recorded_at "
                "FROM aegis.events WHERE session_id = %s ORDER BY ordinal", (session,),
            ).fetchall()
            edges = conn.execute(
                "SELECT child_event_id, parent_event_id, child_ordinal, parent_ordinal "
                "FROM aegis.event_dependencies WHERE session_id = %s ORDER BY 1, 2", (session,),
            ).fetchall()
        return metadata, tuple(events), tuple(edges)

    def expect_sqlstate(self, dsn, state, statement, params=()):
        with self.assertRaises(psycopg.Error) as caught:
            with psycopg.connect(dsn) as conn:
                conn.execute(statement, params)
        self.assertEqual(caught.exception.sqlstate, state, str(caught.exception))

    def named_graph(self, owner, session, tag):
        store = PostgresProvenanceStore(fixture_dsn(application_name=tag))
        return store.graph(owner, session)

    def wait_for_lock(self, tag, future):
        """Observe the real blocked backend, rather than assume a timed sleep races."""
        deadline = time.monotonic() + 10
        with self.admin() as conn:
            conn.autocommit = True
            while time.monotonic() < deadline:
                rows = conn.execute(
                    "SELECT wait_event_type FROM pg_catalog.pg_stat_activity "
                    "WHERE application_name = %s AND datname = current_database()",
                    (tag,),
                ).fetchall()
                if any(row[0] == "Lock" for row in rows):
                    return
                if future.done():
                    # Surface the worker exception instead of hiding it behind a timeout.
                    future.result()
                    self.fail(f"Backend {tag} completed before the expected lock")
                time.sleep(0.02)
        self.fail(f"Backend {tag} did not report a lock wait")

    def test_P01_restart_persists(self):
        before = os.environ.get("AEGIS_TEST_POSTMASTER_BEFORE")
        self.assertIsNotNone(before, "P01 requires the harness to restart the physical database")
        with self.admin() as conn:
            after = conn.execute(
                "SELECT extract(epoch FROM pg_postmaster_start_time())"
            ).fetchone()[0]
            rows = conn.execute(
                "SELECT a.agent_id, s.session_id FROM aegis.agents a "
                "JOIN aegis.sessions s USING (agent_id) WHERE a.agent_key = %s",
                (RESTART_AGENT_KEY,),
            ).fetchall()
        self.assertNotEqual(after, Decimal(before))
        self.assertGreater(after, Decimal(before))
        self.assertEqual(len(rows), 1)
        owner, session = rows[0]
        graph = self.store.graph(owner, session)
        self.assertEqual(
            graph.get("tool-restart"),
            ProvenanceEvent("tool-restart", EventKind.TOOL, ("agent-restart",)),
        )
        self.assertEqual(graph.source_ids("tool-restart"), ("source-restart",))
        self.assertEqual(graph.descendant_ids("source-restart"), ("agent-restart", "tool-restart"))
        self.assertEqual(graph.ancestor_ids("tool-restart"), ("agent-restart", "source-restart"))
        self.assertEqual(self.snapshot(session)[0][3], 4)

    def test_P02_shared_ancestors(self):
        _, _, graph = self.owner_session()
        for name in ("source-a", "source-b", "unrelated"):
            graph.add(ProvenanceEvent(name, EventKind.SOURCE))
        graph.add(ProvenanceEvent("agent-a", EventKind.AGENT, ("source-a",)))
        graph.add(ProvenanceEvent("agent-b", EventKind.AGENT, ("source-b", "source-a")))
        graph.add(ProvenanceEvent("tool-a", EventKind.TOOL, ("agent-b", "agent-a")))
        self.assertEqual(
            graph.ancestor_ids("tool-a"),
            ("agent-a", "agent-b", "source-a", "source-b"),
        )
        self.assertEqual(graph.source_ids("tool-a"), ("source-a", "source-b"))
        self.assertEqual(graph.get("tool-a").parent_ids, ("agent-a", "agent-b"))
        self.assertEqual(graph.source_ids("source-a"), ("source-a",))
        self.assertEqual(graph.ancestor_ids("source-a"), ())

    def test_P03_session_reuses_ids_but_not_edges(self):
        owner, session1, graph1 = self.owner_session()
        session2 = self.store.create_session(owner)
        graph2 = self.store.graph(owner, session2)
        graph1.add(ProvenanceEvent("same", EventKind.SOURCE))
        graph2.add(ProvenanceEvent("same", EventKind.SOURCE))
        graph1.add(ProvenanceEvent("private-parent", EventKind.SOURCE))
        graph2.add(ProvenanceEvent("derived", EventKind.AGENT, ("same",)))
        self.assertEqual(graph2.source_ids("derived"), ("same",))
        for query in (graph2.get, graph2.ancestor_ids, graph2.source_ids):
            with self.assertRaises(KeyError):
                query("private-parent")
        saved = self.snapshot(session2)
        with self.assertRaises(ValueError):
            graph2.add(ProvenanceEvent("bad", EventKind.AGENT, ("private-parent",)))
        self.assertEqual(self.snapshot(session2), saved)
        self.assertEqual(len(self.snapshot(session1)[1]), 2)

    def test_P04_invalid_metadata_and_duplicates_do_not_mutate(self):
        owner, session, graph = self.owner_session()
        graph.add(ProvenanceEvent("source", EventKind.SOURCE))
        graph.add(ProvenanceEvent("derived", EventKind.AGENT, ("source",)))
        saved = self.snapshot(session)
        with self.assertRaises(ValueError):
            graph.add(ProvenanceEvent("source", EventKind.TOOL, ("derived",)))
        self.assertEqual(self.snapshot(session), saved)
        # Bypass the dataclass to verify the restricted DB function rejects bad input too.
        cases = [
            ("source", "source", [], "23505"),
            ("bad", "agent", ["source", "source"], "22023"),
            ("bad", "agent", ["bad"], "22023"),
            ("bad", "invalid", [], "22023"),
            ("bad id", "source", [], "22023"),
            ("a" * 129, "source", [], "22023"),
            ("bad", "agent", [None], "22023"),
        ]
        for event_id, kind, parents, state in cases:
            with self.subTest(event_id=event_id, kind=kind, state=state):
                self.expect_sqlstate(
                    fixture_dsn(), state, APPEND_SQL, (owner, session, event_id, kind, parents)
                )
                self.assertEqual(self.snapshot(session), saved)
        # Duplicate agent key stays an explicit conflict.
        key = "dupe-" + uuid4().hex
        self.store.register_agent(key)
        with self.assertRaises(ValueError):
            self.store.register_agent(key)
        with self.admin() as conn:
            n = conn.execute("SELECT count(*) FROM aegis.agents WHERE agent_key=%s", (key,)).fetchone()[0]
        self.assertEqual(n, 1)

    def test_P05_invalid_parent_set_atomic(self):
        owner, session, graph = self.owner_session()
        graph.add(ProvenanceEvent("source", EventKind.SOURCE))
        saved = self.snapshot(session)
        for event_id, kind, parents in [
            ("bad-source", "source", ["source"]),
            ("bad-agent", "agent", []),
            ("bad-tool", "tool", ["source", "missing"]),
        ]:
            with self.subTest(event_id=event_id):
                self.expect_sqlstate(fixture_dsn(), "22023", APPEND_SQL,
                                     (owner, session, event_id, kind, parents))
                self.assertEqual(self.snapshot(session), saved)
        with self.assertRaises(ValueError):
            graph.add(ProvenanceEvent("bad-tool", EventKind.TOOL, ("source", "missing")))
        self.assertEqual(self.snapshot(session), saved)

    def test_P06_injected_second_edge_failure_rolls_back(self):
        owner, session, graph = self.owner_session()
        graph.add(ProvenanceEvent("source-a", EventKind.SOURCE))
        graph.add(ProvenanceEvent("source-b", EventKind.SOURCE))
        saved = self.snapshot(session)
        # Test-only privileged fixture: trigger fails on a subsequent edge only if
        # the child and a previous edge are already visible in the transaction.
        # It runs just for this UUID/child, and is removed even if assertions fail.
        name = "test_edge_failure_" + uuid4().hex
        ident = sql.Identifier(name)
        trigger_body = sql.SQL("""
            CREATE FUNCTION aegis.{}() RETURNS trigger LANGUAGE plpgsql
            SET search_path = pg_catalog, aegis, pg_temp AS $test$
            BEGIN
                IF NEW.session_id = {}::uuid AND NEW.child_event_id = 'tool-rollback'
                    AND EXISTS(SELECT 1 FROM aegis.events e
                        WHERE e.session_id=NEW.session_id AND e.event_id=NEW.child_event_id)
                    AND EXISTS(SELECT 1 FROM aegis.event_dependencies d
                        WHERE d.session_id=NEW.session_id AND d.child_event_id=NEW.child_event_id)
                THEN
                    RAISE EXCEPTION USING ERRCODE='P0001',
                        MESSAGE='test injected failure after first edge';
                END IF;
                RETURN NEW;
            END;
            $test$
        """).format(ident, sql.Literal(str(session)))
        try:
            with self.admin() as conn:
                conn.execute(trigger_body)
                conn.execute(sql.SQL("REVOKE ALL ON FUNCTION aegis.{}() FROM PUBLIC").format(ident))
                conn.execute(sql.SQL(
                    "CREATE TRIGGER {} BEFORE INSERT ON aegis.event_dependencies "
                    "FOR EACH ROW EXECUTE FUNCTION aegis.{}()"
                ).format(ident, ident))
            with self.assertRaisesRegex(psycopg.errors.RaiseException, "test injected failure after first edge"):
                graph.add(ProvenanceEvent("tool-rollback", EventKind.TOOL, ("source-a", "source-b")))
            self.assertEqual(self.snapshot(session), saved)
        finally:
            with self.admin() as conn:
                conn.execute(sql.SQL("DROP TRIGGER IF EXISTS {} ON aegis.event_dependencies").format(ident))
                conn.execute(sql.SQL("DROP FUNCTION IF EXISTS aegis.{}()").format(ident))
        # The same event can be retried successfully using the rolled-back ordinal.
        graph.add(ProvenanceEvent("tool-rollback", EventKind.TOOL, ("source-a", "source-b")))
        self.assertEqual(graph.source_ids("tool-rollback"), ("source-a", "source-b"))
        self.assertEqual(self.snapshot(session)[0][3], saved[0][3] + 1)

    def test_P07_spoofed_ordinals_and_cross_session_fk(self):
        owner, session, graph = self.owner_session()
        other_session = self.store.create_session(owner)
        other = self.store.graph(owner, other_session)
        graph.add(ProvenanceEvent("source-a", EventKind.SOURCE))
        graph.add(ProvenanceEvent("source-b", EventKind.SOURCE))
        graph.add(ProvenanceEvent("child", EventKind.AGENT, ("source-b",)))
        other.add(ProvenanceEvent("foreign", EventKind.SOURCE))
        saved = self.snapshot(session)
        # source-a actually has ordinal 1; a forged ordinal 2 passes the local
        # ordering check but cannot match the composite parent FK.
        self.expect_sqlstate(fixture_dsn(admin=True), "23503", EDGE_SQL,
                             (session, "child", "source-a", 3, 2))
        # Candidate FK can match a parent in the other session only: must fail.
        self.expect_sqlstate(fixture_dsn(admin=True), "23503", EDGE_SQL,
                             (session, "child", "foreign", 3, 1))
        self.assertEqual(self.snapshot(session), saved)
        self.assertEqual(len(self.snapshot(other_session)[1]), 1)

    def test_P08_race_same_event_id(self):
        owner, session, graph = self.owner_session()
        graph.add(ProvenanceEvent("source", EventKind.SOURCE))
        barrier = threading.Barrier(2)

        def attempt():
            barrier.wait(timeout=10)
            try:
                self.store.graph(owner, session).add(
                    ProvenanceEvent("same", EventKind.AGENT, ("source",))
                )
                return "inserted"
            except ValueError as exc:
                self.assertIn("duplicate", str(exc))
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(attempt) for _ in range(2)]
            self.assertCountEqual([f.result(timeout=35) for f in futures], ["inserted", "conflict"])
        state = self.snapshot(session)
        self.assertEqual(state[0][3], 3)
        self.assertEqual(len(state[1]), 2)
        self.assertEqual(state[2], (("same", "source", 2, 1),))

    def test_P09_uncommitted_parent_then_commit_or_rollback(self):
        for commit_parent in (True, False):
            with self.subTest(commit_parent=commit_parent):
                owner, session, graph = self.owner_session()
                parent_conn = psycopg.connect(fixture_dsn())
                tag = "p09-child-" + uuid4().hex
                pool = ThreadPoolExecutor(max_workers=1)
                try:
                    # Keep the session lock and source row uncommitted.
                    parent_conn.execute(APPEND_SQL, (owner, session, "parent", "source", []))
                    child = self.named_graph(owner, session, tag)
                    future = pool.submit(child.add, ProvenanceEvent("child", EventKind.TOOL, ("parent",)))
                    self.wait_for_lock(tag, future)
                    if commit_parent:
                        parent_conn.commit()
                        future.result(timeout=35)
                    else:
                        parent_conn.rollback()
                        with self.assertRaises(ValueError):
                            future.result(timeout=35)
                finally:
                    # Release the lock before waiting on the worker, even on assertion failure.
                    parent_conn.rollback()
                    parent_conn.close()
                    pool.shutdown(wait=True)
                if commit_parent:
                    self.assertEqual(graph.source_ids("child"), ("parent",))
                    self.assertEqual(self.snapshot(session)[0][3], 3)
                else:
                    self.assertEqual(self.snapshot(session)[0][3], 1)
                    self.assertEqual(self.snapshot(session)[1:], ((), ()))

    def test_P10_independent_sessions_progress_while_one_is_locked(self):
        owner, session1, _ = self.owner_session()
        session2 = self.store.create_session(owner)
        conn = psycopg.connect(fixture_dsn())
        tag = "p10-blocked-" + uuid4().hex
        pool = ThreadPoolExecutor(max_workers=2)
        try:
            conn.execute(APPEND_SQL, (owner, session1, "source", "source", []))
            first = self.named_graph(owner, session1, tag)
            blocked = pool.submit(first.add, ProvenanceEvent("child", EventKind.AGENT, ("source",)))
            self.wait_for_lock(tag, blocked)
            second = self.named_graph(owner, session2, "p10-independent-" + uuid4().hex)
            independent = pool.submit(second.add, ProvenanceEvent("source", EventKind.SOURCE))
            independent.result(timeout=10)  # Must finish before releasing the first session's lock.
            self.assertFalse(blocked.done())
            conn.commit()
            blocked.result(timeout=35)
        finally:
            conn.rollback()
            conn.close()
            pool.shutdown(wait=True)
        self.assertEqual(self.snapshot(session1)[0][3], 3)
        self.assertEqual(self.snapshot(session2)[0][3], 2)
        self.assertEqual(self.snapshot(session2)[1][0][:3], ("source", 1, "source"))

    def test_P11_close_races_append(self):
        owner, session, graph = self.owner_session()
        graph.add(ProvenanceEvent("source", EventKind.SOURCE))
        conn = psycopg.connect(fixture_dsn())
        tag = "p11-append-" + uuid4().hex
        pool = ThreadPoolExecutor(max_workers=1)
        try:
            conn.execute("SELECT aegis.close_session(%s, %s)", (owner, session))
            child = self.named_graph(owner, session, tag)
            blocked = pool.submit(child.add, ProvenanceEvent("child", EventKind.TOOL, ("source",)))
            self.wait_for_lock(tag, blocked)
            conn.commit()
            with self.assertRaisesRegex(ValueError, "closed"):
                blocked.result(timeout=35)
        finally:
            conn.rollback()
            conn.close()
            pool.shutdown(wait=True)
        closed = self.snapshot(session)
        self.assertIsNotNone(closed[0][2])
        self.assertEqual(closed[0][3], 2)
        self.store.close_session(owner, session)  # Authorized close is idempotent.
        with self.assertRaisesRegex(ValueError, "closed"):
            graph.add(ProvenanceEvent("late", EventKind.SOURCE))
        self.assertEqual(self.snapshot(session), closed)
        self.assertEqual(graph.source_ids("source"), ("source",))

    def test_P12_runtime_cannot_read_or_directly_mutate_tables(self):
        owner, session, graph = self.owner_session()
        graph.add(ProvenanceEvent("source", EventKind.SOURCE))
        graph.add(ProvenanceEvent("child", EventKind.TOOL, ("source",)))
        saved = self.snapshot(session)
        attempts = [
            ("SELECT * FROM aegis.events WHERE session_id=%s", (session,)),
            ("INSERT INTO aegis.events (session_id,event_id,ordinal,event_kind) "
             "VALUES (%s,'rogue',3,'source')", (session,)),
            ("UPDATE aegis.events SET event_id='mutated' WHERE session_id=%s AND event_id='source'",
             (session,)),
            ("DELETE FROM aegis.events WHERE session_id=%s AND event_id='source'", (session,)),
            (EDGE_SQL, (session, "child", "source", 2, 1)),
            ("UPDATE aegis.event_dependencies SET parent_event_id='forged' WHERE session_id=%s",
             (session,)),
            ("DELETE FROM aegis.event_dependencies WHERE session_id=%s", (session,)),
            ("UPDATE aegis.sessions SET next_ordinal=99 WHERE session_id=%s", (session,)),
            ("SELECT aegis.assert_event_access(%s::uuid,%s::uuid,%s::text)",
             (owner, session, "source")),
        ]
        for statement, params in attempts:
            with self.subTest(statement=statement):
                self.expect_sqlstate(fixture_dsn(), "42501", statement, params)
        self.assertEqual(self.snapshot(session), saved)

    def test_P13_constraint_rejects_cycle(self):
        _, session, graph = self.owner_session()
        graph.add(ProvenanceEvent("source", EventKind.SOURCE))
        graph.add(ProvenanceEvent("middle", EventKind.AGENT, ("source",)))
        graph.add(ProvenanceEvent("leaf", EventKind.TOOL, ("middle",)))
        saved = self.snapshot(session)
        # Existing leaf -> middle. An inverse middle -> leaf closes a cycle;
        # both FK endpoints are genuine, but the strict ordinal check must fail.
        self.expect_sqlstate(fixture_dsn(admin=True), "23514", EDGE_SQL,
                             (session, "middle", "leaf", 2, 3))
        self.assertEqual(self.snapshot(session), saved)

    def test_P14_foreign_or_missing_session_does_not_disclose(self):
        _, session, graph = self.owner_session()
        graph.add(ProvenanceEvent("private-source", EventKind.SOURCE))
        stranger = self.store.register_agent("stranger-" + uuid4().hex)
        saved = self.snapshot(session)
        for inaccessible in (session, uuid4()):
            foreign = self.store.graph(stranger, inaccessible)
            for query in (foreign.get, foreign.ancestor_ids, foreign.source_ids):
                with self.assertRaisesRegex(PermissionError, "session unavailable"):
                    query("private-source")
            with self.assertRaisesRegex(PermissionError, "session unavailable"):
                foreign.add(ProvenanceEvent("intruder", EventKind.SOURCE))
            with self.assertRaisesRegex(PermissionError, "session unavailable"):
                self.store.close_session(stranger, inaccessible)
        self.assertEqual(self.snapshot(session), saved)
        # The trusted caller-supplied owner UUID is context, not authentication;
        # this checks scope enforcement, not end-user identity.

    def test_P15_long_chain_and_shared_dag_match_prototype(self):
        _, session, graph = self.owner_session()
        memory = ProvenanceGraph()
        start = time.perf_counter()

        def add(event):
            graph.add(event)
            memory.add(event)

        add(ProvenanceEvent("source", EventKind.SOURCE))
        last = "source"
        for n in range(1100):
            child = f"event-{n:04d}"
            add(ProvenanceEvent(child, EventKind.AGENT, (last,)))
            last = child
        self.assertEqual(len(graph.ancestor_ids(last)), 1100)
        self.assertEqual(graph.source_ids(last), ("source",))
        add(ProvenanceEvent("branch-a", EventKind.AGENT, (last,)))
        add(ProvenanceEvent("branch-b", EventKind.AGENT, (last,)))
        add(ProvenanceEvent("merge", EventKind.TOOL, ("branch-b", "branch-a")))
        append_seconds = time.perf_counter() - start
        query_start = time.perf_counter()
        ancestors = graph.ancestor_ids("merge")
        sources = graph.source_ids("merge")
        query_ms = (time.perf_counter() - query_start) * 1000
        self.assertEqual(ancestors, memory.ancestor_ids("merge"))
        self.assertEqual(sources, memory.source_ids("merge"))
        self.assertEqual(len(ancestors), 1103)
        # Inspect the same scoped recursive-query shape used inside ancestor_ids,
        # not the opaque SQL wrapper call; privileged synthetic fixture only.
        with self.admin() as conn:
            plan = conn.execute("""
                EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
                WITH RECURSIVE reachable(id) AS (
                    SELECT %s::text COLLATE "C"
                    UNION
                    SELECT d.parent_event_id::text COLLATE "C"
                    FROM reachable r JOIN aegis.event_dependencies d
                        ON d.session_id=%s AND d.child_event_id=r.id
                )
                SELECT r.id FROM reachable r WHERE r.id <> %s ORDER BY r.id COLLATE "C"
            """, ("merge", session, "merge")).fetchone()[0][0]
        self.assertIn("Execution Time", plan)

        def plan_nodes(node):
            yield node.get("Node Type", "unknown")
            for sub in node.get("Plans", []):
                yield from plan_nodes(sub)

        print(f"P15 measured fixture: ingestion/initial queries {append_seconds:.3f}s; "
              f"ancestor+source calls {query_ms:.3f}ms; "
              f"representative recursive EXPLAIN execution {plan['Execution Time']:.3f}ms; "
              f"nodes={list(plan_nodes(plan['Plan']))}")

    def test_P16_ordinal_exhaustion_rolls_back(self):
        _, session, graph = self.owner_session()
        graph.add(ProvenanceEvent("source", EventKind.SOURCE))
        with self.admin() as conn:
            conn.execute("UPDATE aegis.sessions SET next_ordinal=%s WHERE session_id=%s",
                         (2**63 - 1, session))
        saved = self.snapshot(session)
        with self.assertRaisesRegex(ValueError, "ordinal exhausted"):
            graph.add(ProvenanceEvent("overflow", EventKind.SOURCE))
        self.assertEqual(self.snapshot(session), saved)
        self.assertEqual(graph.get("source"), ProvenanceEvent("source", EventKind.SOURCE))


if __name__ == "__main__":
    unittest.main()
