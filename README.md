# MERIDIAN-AEGIS

**AI Agent Security Intelligence Platform**

MERIDIAN-AEGIS is an early-stage public research and engineering project for understanding, evaluating, and controlling the security risks of AI agents. It focuses on what information an agent uses, where that information came from, how it influences subsequent actions, and which security policies govern those actions.

**Status:** The in-memory provenance graph is verified. Phase 2 adds a PostgreSQL persistence implementation candidate; database integration tests must pass before it is treated as complete. Enforcement and the web application remain planned.

## The problem

AI agents consume external documents, memory, APIs, and tool outputs. A malicious instruction or untrusted input may influence later agent decisions, even when the original input is no longer visible. Examining a single prompt or tool call does not necessarily reveal the chain of dependencies.

AEGIS investigates whether explicit data provenance and context-aware policy decisions can help identify affected actions, explain authorization decisions, and evaluate the trade-off between security and legitimate task completion.

## Project direction

| Capability | Goal | Status |
| --- | --- | --- |
| Provenance Tracking Engine | Track explicit source, agent, and tool event dependencies. | Verified in-memory prototype; PostgreSQL adapter awaiting integration validation |
| Risk Propagation Graph | Explore which downstream events could be affected by a risky source. | Planned |
| Context-Aware Authorization | Evaluate actions against role, resource, source context, and deterministic policies. | Planned |
| Security Audit & Policy Simulation | Record decision reasons and replay historical events under candidate policies. | Planned |
| Security Benchmark Lab | Compare protection approaches with controlled synthetic workloads. | Planned |
| Security Dashboard | Visualize provenance, decision history, and experiment results. | Planned |
| Selective Memory Recovery | Explore isolation and recovery of affected memory versions. | Research candidate |

### Differentiation goals

- Trace declared information dependencies across agent and tool events instead of relying solely on input filtering.
- Make security decisions explainable through source references, policy reasons, and auditable records.
- Evaluate security alongside legitimate task success, false positives, latency, and provenance accuracy rather than claiming protection without measurements.

These are research goals, not claims of proven superiority or novelty. Prior-art comparison and experiments are required before drawing conclusions.

## Architecture direction

The intended MVP is a modular backend with a separate dashboard. The diagram is a design proposal. The in-memory graph is verified; the PostgreSQL persistence candidate has not yet passed integration validation.

```mermaid
flowchart LR
    A[External data and agent events] --> B[Event ingestion]
    B --> C[Provenance graph]
    C --> D[Risk context]
    D --> E[Policy evaluation]
    E --> F[Allow / Deny / Review]
    E --> G[Decision audit]
    C --> H[Dashboard]
    G --> H
    G --> I[Policy simulation and benchmarks]
```

**Current implementation:** Python 3.12. The dependency-free in-memory graph stores opaque identifiers and parent relationships, not raw prompts or documents. The PostgreSQL 17 adapter uses Psycopg 3 and a restricted transactional write interface.

**Proposed stack, subject to design review:** FastAPI, PostgreSQL, SQLAlchemy, Docker, React, and a policy engine. Keep the architecture modular and introduce additional infrastructure only where justified. The development focus is approximately 70% backend, database, security, and infrastructure; 30% frontend and UX.

### PostgreSQL persistence (Phase 2)

The [database design](docs/architecture/database-design.md), [editable ERD](docs/architecture/database-erd.drawio), [PNG preview](docs/architecture/database-erd.png), and [ADR 0001](docs/adr/0001-provenance-persistence.md) describe the four core relations. The candidate implementation consists of:

- [Migration 001](database/migrations/001_provenance.sql): agents, sessions, events, and event dependencies; composite foreign keys, immutable ordinal ordering through the restricted interface, and indexes.
- [PostgreSQL adapter](backend/aegis/postgres.py): a session-bound graph with the existing event model and a transaction per operation.
- [Isolated test harness](scripts/run_postgres_tests.py): a private Docker Compose network, disposable test credentials, persistent test volume, physical database restart, and the P01–P16 integration cases. No host database port is published.

The service must authenticate callers and supply an authorized agent/session context. An agent UUID is not proof of identity. The runtime login must have no ownership, administrative authority, or additional table privileges. The candidate does not implement end-user authentication, RLS, production deployment, or verified security efficacy.

#### Reproduce database validation

Run from the repository root with Python 3.12, a running Docker engine and Docker Compose v2; first run requires access to official container images and Python packages.

```shell
python -m unittest discover -s tests -v
python scripts/run_postgres_tests.py
```

The first command runs the dependency-free tests and skips database-only tests outside their isolated harness. The second command builds an isolated test image, applies the migration, checks persistence after a real database restart, executes the database tests, and removes only its randomly named test project. A nonzero exit is a failed or blocked run; do not treat it as a pass. Do not use production credentials or data.

For an existing isolated PostgreSQL deployment, a trusted migration owner can apply the SQL once using `psql` with `ON_ERROR_STOP=1`. Provision a dedicated restricted login with membership in `aegis_runtime`; the login must not own schema or tables. Use a secret-managed DSN at application runtime. No production-ready deployment is provided.

```python
import os
from backend.aegis import EventKind, ProvenanceEvent
from backend.aegis.postgres import PostgresProvenanceStore

store = PostgresProvenanceStore(os.environ["AEGIS_RUNTIME_DSN"])
agent_id = store.register_agent("demo-agent")
session_id = store.create_session(agent_id)
graph = store.graph(agent_id, session_id)
graph.add(ProvenanceEvent("document-1", EventKind.SOURCE))
graph.add(ProvenanceEvent("tool-1", EventKind.TOOL, ("document-1",)))
assert graph.source_ids("tool-1") == ("document-1",)
```

This database example requires a migrated database and installed `requirements-db.txt`; it is not a substitute for the integration suite. Persist the agent/session IDs in an authorized application context to reopen the same graph later. Duplicate registration and event IDs are conflicts, not upserts. Parent order is represented as a set and returned in lexical order.

## Quick start

Requirements for the in-memory prototype: Python 3.12 and Git. No third-party packages or paid LLM service are required for its unit tests. Database validation has separate requirements above.

```shell
git clone https://github.com/seeun-jang/MERIDIAN-AEGIS.git
cd MERIDIAN-AEGIS
python -m unittest discover -s tests -v
```

### Example: trace an event to its sources

```python
from backend.aegis import EventKind, ProvenanceEvent, ProvenanceGraph

graph = ProvenanceGraph()
graph.add(ProvenanceEvent("document-1", EventKind.SOURCE))
graph.add(ProvenanceEvent("agent-step-1", EventKind.AGENT, ("document-1",)))
graph.add(ProvenanceEvent("tool-call-1", EventKind.TOOL, ("agent-step-1",)))

assert graph.source_ids("tool-call-1") == ("document-1",)
assert graph.ancestor_ids("tool-call-1") == ("agent-step-1", "document-1")
```

The graph rejects duplicate event IDs, unknown parent references, sources with parents, derived events without parents, repeated parents, and self-references. Parents must be registered before their children; this prevents cycles during insertion. Ancestor and source queries deduplicate shared dependencies and return IDs in lexical order.

### Current limitations

- Events represent explicitly declared dependencies, not verified semantic information flow. The prototype does not authenticate event producers.
- The in-memory backend is process-local and not thread-safe. The PostgreSQL adapter is intended to provide durable storage, but must pass the integration suite before that claim is verified. Never use sensitive values as identifiers.
- There is no HTTP service, tool execution, risk scoring, policy enforcement, or verified security effectiveness yet.
- Security experiments will use synthetic data and isolated test environments, not real credentials or unauthorized systems.

## Research and evaluation

Initial research references include [Fides](https://arxiv.org/abs/2505.23643), which explores information-flow control for AI agents, and [AgentDojo](https://arxiv.org/abs/2406.13352), an agent security evaluation framework. These are reference material, not dependencies integrated into the current prototype.

The intended evaluation compares an unprotected baseline, a static-policy baseline, and provenance-aware authorization under consistent workloads. Planned metrics include unauthorized-action blocking, legitimate task success, false positives, provenance accuracy, and p95 latency. No benchmark results are claimed before experiments are run.

## Development roadmap

| Phase | Focus |
| --- | --- |
| 1 | Provenance prototype, requirements, threat model, and architecture decisions |
| 2 | Database schema, persistence, event ingestion, and API contracts |
| 3 | Risk graph, deterministic policy decisions, and decision audit |
| 4 | Dashboard and historical policy simulation |
| 5 | Comparative benchmarks, integration tests, deployment, and technical report |

The scope and sequencing may change following research and design review.

## Development journal

See the [development journal](docs/devlog/README.md) for dated engineering increments, design rationale, actual validation, limitations, and GitHub references. Each entry distinguishes completed work from proposed follow-up.

- [Day 01 — Provenance lineage prototype (2026-12-22)](docs/devlog/2026-12-22.md)
- [2026-12-24 — PostgreSQL persistence implementation](docs/devlog/2026-12-24.md)

Development follows small, tested changes on working branches, followed by review and merge. Public documentation is in English; commit messages describe why the change was made, what changed, how it was verified, and remaining limitations.
