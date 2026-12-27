"""Provision disposable integration-test data; never use against a real database."""

from __future__ import annotations

import os
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from backend.aegis.provenance import EventKind, ProvenanceEvent
from backend.aegis.postgres import PostgresProvenanceStore

# The fixture deliberately has a fixed private host/database, not caller-supplied DSNs.
DB_HOST = "db"
DB_NAME = "aegis_test"
RUNTIME_USER = "aegis_test_runtime"
RESTART_AGENT_KEY = "p01-restart-owner"


def fixture_dsn(*, admin: bool = False, application_name: str = "aegis-test") -> str:
    if os.environ.get("AEGIS_TEST_INTEGRATION") != "1":
        raise RuntimeError("This fixture must be started by the isolated integration harness")
    password_name = "AEGIS_TEST_ADMIN_PASSWORD" if admin else "AEGIS_TEST_RUNTIME_PASSWORD"
    password = os.environ.get(password_name)
    if not password:
        raise RuntimeError("Missing disposable integration-test credentials")
    return make_conninfo(
        host=DB_HOST, dbname=DB_NAME, user="postgres" if admin else RUNTIME_USER,
        password=password, application_name=application_name, connect_timeout=5,
        options="-c statement_timeout=30000",
    )


def setup() -> None:
    migrations = Path(__file__).resolve().parents[1] / "database/migrations"
    with psycopg.connect(fixture_dsn(admin=True), autocommit=True) as conn:
        dbname, server_version = conn.execute(
            "SELECT current_database(), current_setting('server_version_num')"
        ).fetchone()
        if dbname != DB_NAME or not 170000 <= int(server_version) < 180000:
            raise RuntimeError("Fixture requires a new isolated PostgreSQL 17 aegis_test database")
        if conn.execute("SELECT to_regnamespace('aegis')").fetchone()[0] is not None:
            raise RuntimeError("Aegis schema already exists; refusing to overwrite it")
        for name in ("001_provenance.sql", "002_impact.sql", "003_risk_reachability.sql"):
            conn.execute((migrations / name).read_text(encoding="utf-8"), prepare=False)
        conn.execute(
            sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                    "NOREPLICATION NOBYPASSRLS INHERIT PASSWORD {}").format(
                sql.Identifier(RUNTIME_USER),
                sql.Literal(os.environ["AEGIS_TEST_RUNTIME_PASSWORD"]),
            )
        )
        conn.execute(sql.SQL("GRANT aegis_runtime TO {}").format(sql.Identifier(RUNTIME_USER)))

    store = PostgresProvenanceStore(fixture_dsn())
    agent_id = store.register_agent(RESTART_AGENT_KEY)
    session_id = store.create_session(agent_id)
    graph = store.graph(agent_id, session_id)
    graph.add(ProvenanceEvent("source-restart", EventKind.SOURCE))
    graph.add(ProvenanceEvent("agent-restart", EventKind.AGENT, ("source-restart",)))
    graph.add(ProvenanceEvent("tool-restart", EventKind.TOOL, ("agent-restart",)))
    print("Migration applied and P01 restart chain seeded.")


if __name__ == "__main__":
    setup()
