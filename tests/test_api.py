"""ASGI contract and negative tests using a synthetic store, not PostgreSQL."""
from hashlib import sha256
from importlib.util import find_spec
import os
import secrets
import unittest
from unittest.mock import patch
from uuid import uuid4

from backend.aegis.errors import EventConflict, InvalidEventReference, ImpactAnalysisTimeout
from backend.aegis.provenance import ProvenanceGraph, ProvenanceEvent, EventKind, MAX_IMPACT_EVENTS

API_AVAILABLE = find_spec("fastapi") is not None and find_spec("httpx") is not None
if API_AVAILABLE:
    from fastapi.testclient import TestClient
    from backend.aegis.api import create_app, create_app_from_env, MAX_BODY_BYTES


class SyntheticGraph(ProvenanceGraph):
    def __init__(self):
        super().__init__()
        self.closed = False

    def add(self, event):
        if self.closed or event.event_id in self._events:
            raise EventConflict("synthetic conflict")
        if any(parent not in self._events for parent in event.parent_ids):
            raise InvalidEventReference("synthetic unknown reference")
        super().add(event)


class SyntheticStore:
    def __init__(self):
        self.sessions = {}

    def provision(self, agent):
        sid = uuid4()
        self.sessions[sid] = (agent, SyntheticGraph())
        return sid

    def graph(self, agent, session):
        owner, graph = self.sessions.get(session, (None, None))
        if owner != agent:
            raise PermissionError("synthetic private detail")
        return graph


@unittest.skipUnless(API_AVAILABLE, "Install requirements-api.txt and requirements-api-test.txt")
class APIContractTests(unittest.TestCase):
    def setUp(self):
        self.owner, self.other = uuid4(), uuid4()
        self.store = SyntheticStore()
        self.sid = self.store.provision(self.owner)
        self.sid2 = self.store.provision(self.owner)
        self.foreign = self.store.provision(self.other)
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

    def assert_error(self, response, status, code):
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.json()["error"]["code"], code)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(set(response.json()), {"error"})

    def test_A01_lineage_diamond(self):
        for name, kind, parents in [("s1", "source", []), ("s2", "source", []),
                                    ("a1", "agent", ["s1"]), ("a2", "agent", ["s2", "s1"]),
                                    ("t", "tool", ["a2", "a1"])]:
            self.assertEqual(self.add(name, kind, parents).status_code, 201)
        for tail, expected in [("/t", {"event_id": "t", "kind": "tool", "parent_ids": ["a1", "a2"]}),
                               ("/t/ancestors", {"event_id": "t", "ancestor_ids": ["a1", "a2", "s1", "s2"]}),
                               ("/t/sources", {"event_id": "t", "source_ids": ["s1", "s2"]}),
                               ("/s1/sources", {"event_id": "s1", "source_ids": ["s1"]}),
                               ("/s1/ancestors", {"event_id": "s1", "ancestor_ids": []})]:
            result = self.client.get(self.path(tail=tail), headers=self.headers())
            self.assertEqual(result.json(), expected)
            self.assertEqual(result.headers["Cache-Control"], "no-store")

    def test_A02_auth_required_all_routes(self):
        for tail in ["/x", "/x/ancestors", "/x/sources", "/x/impact"]:
            r = self.client.get(self.path(tail=tail))
            self.assert_error(r, 401, "unauthorized")
            self.assertEqual(r.headers["WWW-Authenticate"], "Bearer")
        self.assert_error(self.client.post(self.path(), json={"event_id":"x","kind":"source"}),
                          401, "unauthorized")

    def test_A03_bad_and_duplicate_auth(self):
        headers = [[], [("Authorization", "Bearer invalid")],
                   [("Authorization", "Bearer " + secrets.token_hex(32))],
                   [("Authorization", "Basic " + self.token)],
                   [("Authorization", "Bearer " + self.token), ("Authorization", "Bearer " + self.token)]]
        for hdr in headers:
            with self.subTest(count=len(hdr)):
                self.assert_error(self.client.get(self.path(tail="/s"), headers=hdr), 401, "unauthorized")

    def test_A04_foreign_and_missing_session_indistinguishable(self):
        self.assertEqual(self.add("private", sid=self.foreign, token=self.other_token).status_code, 201)
        for tail in ["/private", "/private/ancestors", "/private/sources", "/private/impact"]:
            foreign = self.client.get(self.path(self.foreign, tail), headers=self.headers())
            missing = self.client.get(self.path(uuid4(), tail), headers=self.headers())
            self.assert_error(foreign, 404, "not_found")
            self.assertEqual(foreign.json(), missing.json())
        foreign = self.add("x", sid=self.foreign)
        missing = self.add("x", sid=uuid4())
        self.assert_error(foreign, 404, "not_found")
        self.assertEqual(foreign.json(), missing.json())

    def test_A05_session_local_dependencies(self):
        self.assertEqual(self.add("private", sid=self.sid2).status_code, 201)
        self.assert_error(self.add("derived", "agent", ["private"]), 422, "invalid_reference")
        self.assert_error(self.client.get(self.path(tail="/derived"), headers=self.headers()), 404, "not_found")
        self.assertEqual(self.add("private").status_code, 201)
        self.assertEqual(self.add("derived", "agent", ["private"]).status_code, 201)

    def test_A06_duplicate_and_closed(self):
        self.assertEqual(self.add("s").status_code, 201)
        self.assert_error(self.add("s"), 409, "event_conflict")
        self.store.graph(self.owner, self.sid).closed = True
        self.assert_error(self.add("new"), 409, "event_conflict")
        self.assertEqual(self.client.get(self.path(tail="/s"), headers=self.headers()).status_code, 200)

    def test_A07_spoofed_identity_and_payload_rejected(self):
        for extra in [{"agent_id": str(self.other)}, {"session_id": str(self.foreign)},
                      {"payload": "synthetic-private-marker"}, {"role": "admin"}]:
            result = self.client.post(self.path(), headers=self.headers(),
                                      json={"event_id":"s", "kind":"source", **extra})
            self.assert_error(result, 422, "invalid_request")
            self.assertNotIn("synthetic-private-marker", result.text)
        self.assert_error(self.client.get(self.path(tail="/s"), headers=self.headers()), 404, "not_found")

    def test_A08_invalid_events(self):
        for name, kind, parents in [("x y","source",[]), ("' OR 1=1","source",[]),
                                    ("x","invalid",[]), ("x","source",["p"]), ("x","tool",[]),
                                    ("x","agent",["x"]), ("x","agent",["p","p"]),
                                    ("x","agent",["p"+str(i) for i in range(129)])]:
            self.assert_error(self.add(name, kind, parents), 422, "invalid_request")

    def test_A09_invalid_json_and_duplicate_keys(self):
        for body in [b'{"event_id":', b'{"event_id":"a","event_id":"b","kind":"source"}',
                     b'["bad"]', b'{"event_id":5,"kind":"source"}', b'\xff']:
            r = self.client.post(self.path(), headers={**self.headers(),"Content-Type":"application/json"},
                                 content=body)
            self.assert_error(r, 422, "invalid_request")

    def test_A10_body_limits_and_media_type(self):
        headers = {**self.headers(), "Content-Type":"application/json"}
        self.assert_error(self.client.post(self.path(), headers=headers, content=b"x"*(MAX_BODY_BYTES+1)),
                          413,"payload_too_large")
        self.assert_error(self.client.post(self.path(), headers=headers,
                                           content=iter([b"x"*20000,b"x"*20000])),
                          413,"payload_too_large")
        self.assert_error(self.client.post(self.path(), headers=self.headers(), content=b"{}"),
                          415,"unsupported_media_type")
        self.assert_error(self.client.post(self.path(), headers={**headers,"Content-Encoding":"gzip"},
                                           content=b"{}"), 415,"unsupported_media_type")

    def test_A11_invalid_paths(self):
        self.assert_error(self.client.get(self.path("not-a-uuid", "/s"), headers=self.headers()),
                          422,"invalid_request")
        self.assert_error(self.client.get(self.path(tail="/bad%20id"), headers=self.headers()),
                          422,"invalid_request")

    def test_A12_storage_failure_never_echoes(self):
        with patch.object(self.store, "graph", side_effect=RuntimeError("synthetic-private-marker")):
            for r in [self.add("s"), self.client.get(self.path(tail="/s"), headers=self.headers())]:
                self.assert_error(r, 503,"storage_unavailable")
                self.assertNotIn("synthetic-private-marker", r.text)

    def test_A13_no_public_schema_or_query(self):
        self.assert_error(self.client.get("/docs"), 404, "not_found")
        self.assert_error(self.client.get("/openapi.json"), 404, "not_found")
        self.assert_error(self.client.delete(self.path(tail="/s")), 405, "method_not_allowed")
        self.assert_error(self.client.get(self.path(tail="/s?agent_id=x"), headers=self.headers()),
                          400,"query_not_supported")

    def test_A14_configuration_fails_closed(self):
        for creds in [{}, {"invalid": self.owner}, {"a"*64: "not-uuid"}]:
            with self.assertRaises(ValueError):
                create_app(self.store, creds)
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "Invalid or missing"):
                create_app_from_env()

    def test_A15_rotation_configuration_is_immutable(self):
        self.credentials.clear()
        self.assertEqual(self.add("s").status_code, 201)
        replacement = secrets.token_hex(32)
        with TestClient(create_app(self.store,{sha256(replacement.encode()).hexdigest():self.owner})) as client:
            self.assert_error(client.get(self.path(tail="/s"), headers=self.headers()),401,"unauthorized")
            self.assertEqual(client.get(self.path(tail="/s"),headers=self.headers(replacement)).status_code,200)

    def test_A16_header_bounds(self):
        headers = {**self.headers(), "X-Synthetic": "x"*17000}
        self.assert_error(self.client.get(self.path(tail="/s"), headers=headers),431,"request_too_large")

    def test_A17_impact_contract(self):
        for name, kind, parents in [("s","source",[]),("b","agent",["s"]),
                                    ("a","tool",["s"]),("z","agent",["b","a"]),
                                    ("unrelated","source",[])]:
            self.assertEqual(self.add(name,kind,parents).status_code,201)
        r = self.client.get(self.path(tail="/s/impact"), headers=self.headers())
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.headers["Cache-Control"],"no-store")
        self.assertEqual(r.json(), {"event_id":"s","affected_event_ids":["a","b","z"],
                                    "affected_count":3,"basis":"declared_dependencies"})
        leaf = self.client.get(self.path(tail="/z/impact"), headers=self.headers())
        self.assertEqual(leaf.json()["affected_event_ids"], [])
        self.assert_error(self.client.get(self.path(tail="/missing/impact"),headers=self.headers()),404,"not_found")

    def test_A18_impact_bound_no_partial_result(self):
        graph = self.store.graph(self.owner,self.sid)
        graph.add(ProvenanceEvent("s",EventKind.SOURCE))
        for i in range(MAX_IMPACT_EVENTS):
            graph.add(ProvenanceEvent(f"n{i:04}",EventKind.TOOL,("s",)))
        self.assertEqual(self.client.get(self.path(tail="/s/impact"),headers=self.headers()).json()["affected_count"],MAX_IMPACT_EVENTS)
        graph.add(ProvenanceEvent("overflow",EventKind.TOOL,("s",)))
        self.assert_error(self.client.get(self.path(tail="/s/impact"),headers=self.headers()),422,"impact_limit_exceeded")

    def test_A19_impact_timeout_is_sanitized(self):
        graph = self.store.graph(self.owner,self.sid)
        with patch.object(graph,"descendant_ids",side_effect=ImpactAnalysisTimeout("synthetic-private-marker")):
            r = self.client.get(self.path(tail="/s/impact"),headers=self.headers())
            self.assert_error(r,503,"impact_timeout")
            self.assertNotIn("synthetic-private-marker",r.text)


    def risk(self, seeds, sid=None, token=None):
        return self.client.post(f"/v1/sessions/{sid or self.sid}/risk-analysis",
                                headers=self.headers(token), json={"seeds": seeds})

    def test_A20_risk_contract_read_only(self):
        for name, kind, parents in [("s", "source", []), ("x", "source", []),
                                    ("t", "tool", ["s", "x"])]:
            self.assertEqual(self.add(name, kind, parents).status_code, 201)
        seeds = [{"event_id":"s","label":"untrusted_input"},
                 {"event_id":"x","label":"suspected_injection"}]
        r = self.risk(seeds)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        result = r.json()
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["basis"], "declared_dependencies")
        self.assertEqual(result, self.risk(seeds[::-1]).json())
        self.assertEqual(result["events"][1], {"event_id":"t", "labels":[
            {"label":"suspected_injection","origin_event_ids":["x"],"direct":False},
            {"label":"untrusted_input","origin_event_ids":["s"],"direct":False}]})
        self.assertEqual(self.client.get(self.path(tail="/t"),headers=self.headers()).json()["parent_ids"],["s","x"])

    def test_A21_risk_access_isolation(self):
        self.assertEqual(self.add("private",sid=self.foreign,token=self.other_token).status_code,201)
        seeds = [{"event_id":"private","label":"review_required"}]
        path = f"/v1/sessions/{self.foreign}/risk-analysis"
        self.assert_error(self.client.post(path,json={"seeds":seeds}),401,"unauthorized")
        forbidden = self.risk(seeds,self.foreign)
        self.assert_error(forbidden,404,"not_found")
        self.assertEqual(forbidden.json(),self.risk(seeds,uuid4()).json())
        self.assertEqual(forbidden.json(),self.risk(seeds).json())
        self.assertEqual(self.risk(seeds,self.foreign,self.other_token).status_code,200)

    def test_A22_risk_invalid_data_and_duplicate(self):
        seed = {"event_id":"s","label":"review_required"}
        for seeds in ([], [seed,seed], [seed]*17, [{"event_id":"s","label":"unknown"}],
                      [{"event_id":"bad id","label":"review_required"}],
                      [dict(seed,extra="synthetic marker")]):
            self.assert_error(self.risk(seeds),422,"invalid_request")
        path=f"/v1/sessions/{self.sid}/risk-analysis"
        r=self.client.post(path,headers=self.headers(),json={"seeds":[seed],"agent_id":str(self.other)})
        self.assert_error(r,422,"invalid_request")
        self.assertNotIn(str(self.other),r.text)

    def test_A23_risk_body_and_media_constraints(self):
        path=f"/v1/sessions/{self.sid}/risk-analysis"
        self.assert_error(self.client.post(path,headers=self.headers(),content="hello"),415,"unsupported_media_type")
        headers={**self.headers(),"Content-Type":"application/json"}
        self.assert_error(self.client.post(path,headers=headers,content=b'{"seeds":[],"seeds":[]}'),422,"invalid_request")
        self.assert_error(self.client.post(path,headers=headers,content=b"x"*(MAX_BODY_BYTES+1)),413,"payload_too_large")

    def test_A24_risk_missing_seed_no_partial(self):
        self.assertEqual(self.add("s").status_code,201)
        r=self.risk([{"event_id":"s","label":"review_required"},
                     {"event_id":"missing","label":"untrusted_input"}])
        self.assert_error(r,404,"not_found")

    def test_A25_risk_bound_and_sanitized_timeout(self):
        g=self.store.graph(self.owner,self.sid)
        g.add(ProvenanceEvent("s",EventKind.SOURCE))
        for i in range(MAX_IMPACT_EVENTS):
            g.add(ProvenanceEvent(f"n{i:04}",EventKind.AGENT,("s",)))
        seeds=[{"event_id":"s","label":"review_required"}]
        self.assert_error(self.risk(seeds),422,"impact_limit_exceeded")
        with patch.object(g,"risk_reachability",side_effect=ImpactAnalysisTimeout("sensitive synthetic")):
            r=self.risk(seeds)
            self.assert_error(r,503,"impact_timeout")
            self.assertNotIn("sensitive synthetic",r.text)


if __name__ == "__main__":
    unittest.main()
