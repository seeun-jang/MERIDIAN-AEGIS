# MERIDIAN-AEGIS

**AI Agent Security Intelligence Platform**

MERIDIAN-AEGIS is an early-stage public research and engineering project for understanding, evaluating, and controlling the security risks of AI agents. It focuses on what information an agent uses, where that information came from, how it influences subsequent actions, and which security policies govern those actions.

## Human-Led AI Orchestration

MERIDIAN-AEGIS is developed within **MERIDIAN Studio**, a custom-built virtual AI workspace that orchestrates seven specialized GPT roles under human direction.

The project integrates role-based collaboration, structured task management, automated testing, security reviews, and human approval into a continuous software engineering workflow. It explores human-led AI orchestration across development responsibilities, explicit approval boundaries, and verifiable engineering outcomes. The roles are coordinated GPT perspectives, not independently operating autonomous employees.

### Development workflow

<p align="center">
  <img src="docs/architecture/orchestration-workflow.png" alt="Human-led AI orchestration: project goals and plan approval, seven GPT roles in MERIDIAN Studio, task allocation and development, security review and testing, exact-change approval, working branch and pull request review, and development reports feeding the next cycle." width="700">
</p>

This development model is a separate differentiator from the product's security intelligence capabilities; it is not a claim of proven superiority or fully autonomous software engineering.

**Status:** The in-memory provenance graph and Phase 2 PostgreSQL persistence passed the merged [Phase 2 main CI](https://github.com/seeun-jang/MERIDIAN-AEGIS/actions/runs/51600479636) (17 unit and 16 database tests). Phase 3A private metadata-only ingestion and lineage queries passed [merged main CI](https://github.com/seeun-jang/MERIDIAN-AEGIS/actions/runs/51750342686) (54 distinct tests). Phase 3B-1 bounded downstream impact passed [merged main CI](https://github.com/seeun-jang/MERIDIAN-AEGIS/actions/runs/51953170472) (66 distinct tests). Phase 3B-2 adds request-scoped, deterministic risk-label propagation over declared dependencies; see the [API contract](docs/architecture/provenance-api.md) and latest journal for validation status. Risk scoring, historical policy simulation and the dashboard remain planned.

## The problem

AI agents consume external documents, memory, APIs, and tool outputs. A malicious instruction or untrusted input may influence later agent decisions, even when the original input is no longer visible. Examining a single prompt or tool call does not necessarily reveal the chain of dependencies.

AEGIS investigates whether explicit data provenance and context-aware policy decisions can help identify affected actions, explain authorization decisions, and evaluate the trade-off between security and legitimate task completion.

## Project direction

| Capability | Goal | Status |
| --- | --- | --- |
| Provenance Tracking Engine | Track explicit source, agent, and tool event dependencies. | Verified in-memory graph and Phase 2 PostgreSQL persistence |
| Private Provenance API | Authenticated metadata ingestion and source/ancestor/impact/risk queries with session isolation. | Phases 3A and 3B-1 verified; Phase 3B-2 adds risk analysis |
| Risk Propagation Graph | Trace analyst-supplied risk labels and originating events through declared dependencies. | Phase 3B-2 deterministic label union; scoring and automatic detection not implemented |
| Historical Policy Simulation | Evaluate recorded events against role, resource, source context, and candidate deterministic policies. | Planned |
| Security Audit & Incident Timeline | Reconstruct recorded events and explain simulated policy decisions. | Planned |
| Security Benchmark Lab | Compare protection approaches with controlled synthetic workloads. | Planned |
| Security Dashboard | Visualize provenance, decision history, and experiment results. | Planned |
| Selective Memory Recovery | Explore isolation and recovery of affected memory versions. | Research candidate |

### Differentiation goals

- Trace declared information dependencies across agent and tool events instead of relying solely on input filtering.
- Make historical security analysis explainable through source references, policy reasons, and auditable records.
- Evaluate security alongside legitimate task success, false positives, latency, and provenance accuracy rather than claiming protection without measurements.

These are research goals, not claims of proven superiority or novelty. Prior-art comparison and experiments are required before drawing conclusions.

## Architecture direction

The intended MVP is a modular backend with a separate dashboard. The diagram is a design proposal. The in-memory graph and Phase 2 PostgreSQL persistence are verified; Phase 3A adds the private ingestion/query boundary; Phase 3B-1 adds read-only downstream impact queries; Phase 3B-2 adds a bounded multi-origin label analysis.

![MERIDIAN-AEGIS architecture overview: event ingestion, provenance graph, risk context, historical policy simulation, simulated outcomes, analysis audit, dashboard, and policy simulation benchmarks.](docs/architecture/architecture-overview.png)

**Current implementation:** Python 3.12. The dependency-free in-memory graph stores opaque identifiers and parent relationships, not raw prompts or documents. The PostgreSQL 17 adapter uses Psycopg 3 and a restricted transactional write interface.

**Proposed stack, subject to design review:** FastAPI, PostgreSQL, Psycopg, Docker, React, and a policy engine. Keep the architecture modular and introduce additional infrastructure only where justified. The development focus is approximately 70% backend, database, security, and infrastructure; 30% frontend and UX.

### PostgreSQL persistence (Phase 2)

The [database design](docs/architecture/database-design.md), [editable ERD](docs/architecture/database-erd.drawio), [PNG preview](docs/architecture/database-erd.png), and [ADR 0001](docs/adr/0001-provenance-persistence.md) describe the four core relations. The verified Phase 2 implementation consists of:

- [Migration 001](database/migrations/001_provenance.sql): agents, sessions, events, and event dependencies; composite foreign keys, immutable ordinal ordering through the restricted interface, and indexes.
- [PostgreSQL adapter](backend/aegis/postgres.py): a session-bound graph with the existing event model and a transaction per operation.
- [Isolated test harness](scripts/run_postgres_tests.py): a private Docker Compose network, disposable test credentials, persistent test volume, physical database restart, and the P01–P16 integration cases. No host database port is published.

The service must authenticate callers and supply an authorized agent/session context. An agent UUID is not proof of identity. The runtime login must have no ownership, administrative authority, or additional table privileges. Phase 2 did not implement end-user authentication, RLS, production deployment, or verified security efficacy. Phase 3A adds a private agent credential boundary, not a full identity service.

#### Reproduce database validation

Run from the repository root with Python 3.12, a running Docker engine and Docker Compose v2; first run requires access to official container images and Python packages.

```shell
python -m unittest discover -s tests -v
python scripts/run_postgres_tests.py
```

The first command runs the dependency-free tests, plus API contract tests if their dependencies are installed; it skips database-only tests outside the isolated harness. The second command builds an isolated test image, applies the ordered migrations, checks persistence after a real database restart, executes the database tests, and removes only its randomly named test project. A nonzero exit is a failed or blocked run; do not treat it as a pass. If Docker is unavailable, the [optional native fixture](docs/architecture/provenance-api.md#validation) executes the same integration suite with a trusted local PostgreSQL 17 installation, but does not verify Docker CI. Do not use production credentials or data.

For an existing isolated PostgreSQL deployment, a trusted migration owner can apply unapplied migrations 001, 002, and 003 (in order) once using `psql` with `ON_ERROR_STOP=1`. Provision a dedicated restricted login with membership in `aegis_runtime`; the login must not own schema or tables. Use a secret-managed DSN at application runtime. No production-ready deployment is provided.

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

## Private provenance API (Phases 3A and 3B)

The API provides event registration and event, ancestor, source, downstream impact lookup, and read-only risk scenarios for an authenticated agent in an owned session. It stores only opaque metadata, does not accept raw prompts, and returns a common sanitized error contract. The [API contract and private startup guide](docs/architecture/provenance-api.md) describes setup, security boundaries, limits and exact validation commands. No public deployment is provided.

[Migration 002](database/migrations/002_impact.sql) adds a restricted reverse-traversal function without modifying migration 001. The impact endpoint returns unique downstream event IDs (excluding the seed), their count, and the declared-dependency basis. It rejects sets larger than 1,000 events and applies a five-second PostgreSQL statement timeout; it never returns a partial impact set. This is potential declared impact, not confirmed contamination.

### Risk scenarios (Phase 3B-2)

Supply one to sixteen explicit event/label pairs to the read-only risk-analysis
endpoint. Labels are unioned along recorded dependencies, including the seed
events themselves. Results retain each origin, distinguish direct labels, and
are deterministic. Missing seeds or oversized scenarios fail as a whole.
Migration 003 provides a single ownership-checked PostgreSQL snapshot; a
scenario can contain at most 1,000 distinct events including its seeds. No
labels are persisted and no attack is detected or blocked by this operation.

```python
from backend.aegis import EventKind, ProvenanceEvent, ProvenanceGraph
from backend.aegis.risk import RiskLabel, RiskSeed, analyze_risk

graph = ProvenanceGraph()
graph.add(ProvenanceEvent("doc-1", EventKind.SOURCE))
graph.add(ProvenanceEvent("tool-1", EventKind.TOOL, ("doc-1",)))
result = analyze_risk(graph, (RiskSeed("doc-1", RiskLabel.UNTRUSTED_INPUT),))
assert result["event_count"] == 2
assert result["events"][1]["labels"][0]["origin_event_ids"] == ["doc-1"]
```

See the [risk scenario contract](docs/architecture/provenance-api.md#risk-label-scenarios-phase-3b-2)
for request/response details and limitations.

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
assert graph.descendant_ids("document-1") == ("agent-step-1", "tool-call-1")
```

The graph rejects duplicate event IDs, unknown parent references, sources with parents, derived events without parents, repeated parents, and self-references. Parents must be registered before their children; this prevents cycles during insertion. Ancestor, source, and downstream impact queries deduplicate shared dependencies and return IDs in lexical order.

### Current limitations

- Events represent explicitly declared dependencies, not verified semantic information flow. The underlying graph does not authenticate event producers; the private API authenticates configured agent credentials, not the truth of their declarations.
- The in-memory backend is process-local and not thread-safe. Phase 2 PostgreSQL storage passed the isolated restart and persistence acceptance tests. Never use sensitive values as identifiers.
- The HTTP API is private development infrastructure; no tool execution, risk scoring, policy enforcement, or verified security effectiveness yet. Risk labels are caller-supplied hypotheses, not observed semantic information flow.
- Security experiments will use synthetic data and isolated test environments, not real credentials or unauthorized systems.

## Research and evaluation

Initial research references include [Fides](https://arxiv.org/abs/2505.23643), which explores information-flow control for AI agents, and [AgentDojo](https://arxiv.org/abs/2406.13352), an agent security evaluation framework. These are reference material, not dependencies integrated into the current prototype.

The intended evaluation compares an unprotected baseline, a static-policy baseline, and provenance-aware historical analysis under consistent workloads. Planned metrics include unauthorized-action blocking, legitimate task success, false positives, provenance accuracy, and p95 latency. No benchmark results are claimed before experiments are run. AEGIS is focused on security intelligence and historical analysis; it is separate from EVIDENARC, which focuses on runtime authorization, safe replanning and adversarial execution testing.

## Development roadmap

| Phase | Focus |
| --- | --- |
| 1 | Provenance prototype, requirements, threat model, and architecture decisions |
| 2 | Database schema and persistence (verified) |
| 3A | Private event ingestion / lineage API (verified) |
| 3B-1 | Bounded downstream impact (verified) |
| 3B-2 | Deterministic, request-scoped risk label propagation |
| 3C | Historical policy simulation and decision audit |
| 4 | Security dashboard and incident timeline |
| 5 | Comparative benchmarks, integration tests, deployment, and technical report |

The scope and sequencing may change following research and design review.

## Development journal

See the [development journal](docs/devlog/README.md) for dated engineering increments, design rationale, actual validation, limitations, and GitHub references. Each entry distinguishes completed work from proposed follow-up.

- [Day 01 — Provenance lineage prototype (2026-12-22)](docs/devlog/2026-12-22.md)
- [2026-12-24 — PostgreSQL persistence implementation](docs/devlog/2026-12-24.md)
- [2026-12-25 — Private provenance API](docs/devlog/2026-12-25.md)
- [2026-12-26 — Downstream impact analysis](docs/devlog/2026-12-26.md)
- [2026-12-27 — Multi-origin risk label propagation](docs/devlog/2026-12-27.md)

Development follows small, tested changes on working branches, followed by review and merge. Public documentation is in English; commit messages describe why the change was made, what changed, how it was verified, and remaining limitations.
