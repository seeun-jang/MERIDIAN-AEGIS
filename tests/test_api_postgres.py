"""HTTP-to-PostgreSQL acceptance cases on the private Phase 2 fixture."""
from hashlib import sha256
import os
import json
import secrets
import unittest
from unittest.mock import patch
from uuid import uuid4

INTEGRATION_ENABLED = os.environ.get("AEGIS_TEST_INTEGRATION") == "1"

if INTEGRATION_ENABLED:
    import psycopg
    from fastapi.testclient import TestClient
    from backend.aegis.api import create_app, create_app_from_env
    from backend.aegis.postgres import PostgresProvenanceStore
    from backend.aegis.provenance import MAX_IMPACT_EVENTS
    from scripts.postgres_test_setup import fixture_dsn


@unittest.skipUnless(INTEGRATION_ENABLED, "Run python scripts/run_postgres_tests.py")
class PostgresAPIIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store = PostgresProvenanceStore(fixture_dsn())
        with psycopg.connect(fixture_dsn()) as conn:
            db, ver, login, is_super, member = conn.execute(
                "SELECT current_database(), current_setting('server_version_num'), current_user, "
                "current_setting('is_superuser'), pg_has_role(current_user, 'aegis_runtime', 'MEMBER')"
            ).fetchone()
        if db != "aegis_test" or not 170000 <= int(ver) < 180000 or login != "aegis_test_runtime" or is_super != "off" or not member:
            raise RuntimeError("Not the isolated PostgreSQL 17 runtime fixture")

    def setUp(self):
        self.owner = self.store.register_agent("api-" + uuid4().hex)
        self.other = self.store.register_agent("api-" + uuid4().hex)
        self.sid = self.store.create_session(self.owner)
        self.foreign = self.store.create_session(self.other)
        self.sid2 = self.store.create_session(self.owner)
        self.token, self.other_token = secrets.token_hex(32), secrets.token_hex(32)
        self.credentials = {sha256(t.encode()).hexdigest(): a for t, a in
                            [(self.token, self.owner), (self.other_token, self.other)]}
        self.client = TestClient(create_app(self.store, self.credentials))
        self.addCleanup(self.client.close)

    def path(self, sid=None, tail=""):
        return f"/v1/sessions/{sid or self.sid}/events{tail}"

    def headers(self, token=None):
        return {"Authorization": f"Bearer {token or self.token}"}

    def add(self, name, kind="source", parents=None, sid=None, token=None):
        return self.client.post(self.path(sid), headers=self.headers(token),
                                json={"event_id": name, "kind": kind, "parent_ids": parents or []})

    def snapshot(self, sid):
        with psycopg.connect(fixture_dsn(admin=True)) as conn:
            return (
                conn.execute("SELECT next_ordinal FROM aegis.sessions WHERE session_id=%s",(sid,)).fetchone(),
                conn.execute("SELECT event_id,ordinal,event_kind FROM aegis.events WHERE session_id=%s ORDER BY ordinal",(sid,)).fetchall(),
                conn.execute("SELECT child_event_id,parent_event_id FROM aegis.event_dependencies WHERE session_id=%s ORDER BY 1,2",(sid,)).fetchall(),
            )

    def test_H01_durable_lineage_new_service(self):
        for name,kind,parents in [("s","source",[]),("a","agent",["s"]),("t","tool",["a","s"])]:
            self.assertEqual(self.add(name,kind,parents).status_code,201)
        with TestClient(create_app(PostgresProvenanceStore(fixture_dsn()), self.credentials)) as new:
            self.assertEqual(new.get(self.path(tail="/t"),headers=self.headers()).json(),
                             {"event_id":"t","kind":"tool","parent_ids":["a","s"]})
            self.assertEqual(new.get(self.path(tail="/t/ancestors"),headers=self.headers()).json()["ancestor_ids"],["a","s"])
            self.assertEqual(new.get(self.path(tail="/t/sources"),headers=self.headers()).json()["source_ids"],["s"])

    def test_H02_foreign_session_isolation(self):
        self.assertEqual(self.add("private",sid=self.foreign,token=self.other_token).status_code,201)
        saved = self.snapshot(self.foreign)
        for tail in ["/private","/private/ancestors","/private/sources","/private/impact"]:
            forbidden = self.client.get(self.path(self.foreign,tail),headers=self.headers())
            missing = self.client.get(self.path(uuid4(),tail),headers=self.headers())
            self.assertEqual(forbidden.status_code,404)
            self.assertEqual(forbidden.json(),missing.json())
        self.assertEqual(self.add("x",sid=self.foreign).status_code,404)
        self.assertEqual(self.snapshot(self.foreign),saved)

    def test_H03_invalid_dependency_and_duplicate_atomic(self):
        self.assertEqual(self.add("s").status_code,201)
        self.assertEqual(self.add("private",sid=self.sid2).status_code,201)
        saved = self.snapshot(self.sid)
        for parents in [["s","private"],["s","missing"]]:
            r=self.add("bad","tool",parents)
            self.assertEqual(r.status_code,422)
            self.assertEqual(r.json()["error"]["code"],"invalid_reference")
            self.assertEqual(self.snapshot(self.sid),saved)
        self.assertEqual(self.add("s").status_code,409)
        self.assertEqual(self.snapshot(self.sid),saved)

    def test_H04_closed_session_and_metadata_only(self):
        self.assertEqual(self.add("s").status_code,201)
        self.store.close_session(self.owner,self.sid)
        saved = self.snapshot(self.sid)
        self.assertEqual(self.add("new").status_code,409)
        self.assertEqual(self.client.get(self.path(tail="/s"),headers=self.headers()).status_code,200)
        r=self.client.post(self.path(),headers=self.headers(),
                           json={"event_id":"x","kind":"source","payload":"synthetic marker"})
        self.assertEqual(r.status_code,422)
        self.assertNotIn("synthetic marker",r.text)
        self.assertEqual(self.snapshot(self.sid),saved)

    def test_H05_environment_factory(self):
        # Only generated fixture credentials; configuration is restored after use.
        config = {
            "AEGIS_RUNTIME_DSN": fixture_dsn(),
            "AEGIS_AGENT_TOKEN_DIGESTS": json.dumps({k: str(v) for k, v in self.credentials.items()}),
        }
        with patch.dict(os.environ, config), TestClient(create_app_from_env()) as client:
            self.assertEqual(client.post(self.path(), headers=self.headers(),
                                         json={"event_id":"factory-source","kind":"source"}).status_code, 201)
            self.assertEqual(client.get(self.path(tail="/factory-source/sources"),headers=self.headers()).json(),
                             {"event_id":"factory-source","source_ids":["factory-source"]})
            self.assertEqual(client.get(self.path(tail="/factory-source"),headers=self.headers(self.other_token)).status_code,404)

    def test_H06_impact_diamond_session_isolation_closed_read(self):
        for name,kind,parents in [("s","source",[]),("b","tool",["s"]),("a","agent",["s"]),("z","tool",["a","b"])]:
            self.assertEqual(self.add(name,kind,parents).status_code,201)
        self.assertEqual(self.add("s",sid=self.sid2).status_code,201)
        self.assertEqual(self.add("unrelated","tool",["s"],sid=self.sid2).status_code,201)
        self.store.close_session(self.owner,self.sid)
        saved = self.snapshot(self.sid)
        r = self.client.get(self.path(tail="/s/impact"),headers=self.headers())
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json(),{"event_id":"s","affected_event_ids":["a","b","z"],"affected_count":3,"basis":"declared_dependencies"})
        self.assertEqual(r.headers["Cache-Control"],"no-store")
        self.assertEqual(self.client.get(self.path(tail="/z/impact"),headers=self.headers()).json()["affected_event_ids"],[])
        self.assertEqual(self.snapshot(self.sid),saved)

    def test_H07_impact_exact_bound_and_overflow(self):
        self.assertEqual(self.add("s").status_code,201)
        statement = "SELECT aegis.append_event(%s::uuid,%s::uuid,%s::text,%s::text,%s::text[])"
        with psycopg.connect(fixture_dsn()) as conn:
            for i in range(MAX_IMPACT_EVENTS):
                conn.execute(statement,(self.owner,self.sid,f"n{i:04}","tool",["s"]))
        r = self.client.get(self.path(tail="/s/impact"),headers=self.headers())
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["affected_event_ids"],[f"n{i:04}" for i in range(MAX_IMPACT_EVENTS)])
        self.assertEqual(self.add("overflow","tool",["s"]).status_code,201)
        saved = self.snapshot(self.sid)
        r = self.client.get(self.path(tail="/s/impact"),headers=self.headers())
        self.assertEqual(r.status_code,422)
        self.assertEqual(r.json()["error"]["code"],"impact_limit_exceeded")
        self.assertEqual(set(r.json()),{"error"})
        self.assertEqual(self.snapshot(self.sid),saved)

    def test_H08_impact_database_timeout_no_partial_result(self):
        self.assertEqual(self.add("s").status_code,201)
        with psycopg.connect(fixture_dsn(admin=True)) as conn:
            conn.execute("LOCK TABLE aegis.event_dependencies IN ACCESS EXCLUSIVE MODE")
            r = self.client.get(self.path(tail="/s/impact"),headers=self.headers())
            self.assertEqual(r.status_code,503)
            self.assertEqual(r.json()["error"]["code"],"impact_timeout")
            self.assertEqual(set(r.json()),{"error"})
        self.assertEqual(self.client.get(self.path(tail="/s/impact"),headers=self.headers()).status_code,200)

    def test_H09_impact_function_permission(self):
        with psycopg.connect(fixture_dsn(admin=True)) as conn:
            public_execute = conn.execute(
                "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                "CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a "
                "WHERE n.nspname='aegis' AND p.proname='descendant_ids' AND a.grantee=0 AND a.privilege_type='EXECUTE')"
            ).fetchone()[0]
            self.assertFalse(public_execute)
        with psycopg.connect(fixture_dsn()) as conn:
            self.assertTrue(conn.execute("SELECT has_function_privilege(current_user,'aegis.descendant_ids(uuid,uuid,text)','EXECUTE')").fetchone()[0])
