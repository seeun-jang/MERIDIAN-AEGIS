# ADR 0001 — Proposed persistence model for provenance

Date: 2026-12-22
Status: **Accepted for Phase 2 implementation (2026-12-24)** — integration validation remains required.

## Context

The first AEGIS prototype records immutable event metadata and parent references in a process-local directed acyclic graph. It supports exact source and ancestor queries, but state does not survive restart. The next increment needs durable, queryable metadata with atomic insertion of an event and its complete parent set, isolation between sessions, and an explicit audit-friendly evolution path. Existing behavior is in backend/aegis/provenance.py and tests/test_provenance.py.

## Decision

Adopt PostgreSQL as the initial persistence candidate, using a normalized adjacency-list graph with four core relations: agents, sessions, events and event_dependencies. Keep each session graph associated with one owning agent initially. External event IDs are unique only within the session. Use composite foreign keys to constrain endpoints to the same session, plus immutable server-allocated ordinal values for every event. Include ordinal copies in dependency rows, verified by composite foreign keys, so a local CHECK enforces strict decreasing order from child to parent. The session row lock serializes the append/close protocol and parent validation; complete event insertion, edges and ordinal allocation happen in one transaction.

Keep write authority behind a restricted append operation. Source/derived cardinality and parent pre-registration are cross-row concerns and require explicit transaction-level validation; local CHECK constraints alone are not sufficient. Use recursive lineage queries starting from an authorized (session_id, event_id) context, returning distinct IDs in deterministic lexical order. This is a persistence proposal, not a claim about semantic information flow or proof of security.

See [physical design and test plan](../architecture/database-design.md) and [editable ERD](../architecture/database-erd.drawio).

## Alternatives considered

| Option | Benefits for this project | Trade-offs / reason not selected now |
| --- | --- | --- |
| In-memory graph only | Dependency-free, fast iteration, verified Day 01 behavior. | No durable state or shared transactional store; keep as unit-test baseline. |
| SQLite | Lightweight local relational storage, low setup cost. | Could support a local demo, but the project intends to exercise concurrent multi-client ingestion, controlled database roles and a service-oriented persistence boundary. Do not optimize for a multi-database abstraction in the first increment. |
| Dedicated graph database | May simplify specialized graph traversals at larger scale. | Adds operational and consistency complexity before workload evidence; a separate graph engine would need synchronization with policy/audit metadata. Revisit if measured recursion performance is inadequate. |
| PostgreSQL adjacency list | One relational store for entity metadata, constraints, transactional history, and future policy/audit records. | Requires a running database, migrations, constrained write interface, authorization and concurrency testing. Recursive queries and indexes must be profiled; no performance claim yet. |
| Store parents as a JSON array | Easy event serialization. | Cross-session parent integrity and per-edge reverse queries become harder to constrain; adjacency rows make edges directly queryable and enforceable. |

## Consequences and review conditions

- Four core tables only; no graph database, vector store, memory recovery, live integrations, API endpoints, or policy enforcement added by this ADR.
- The endpoint ordinal copies are constrained redundancy; the event row remains the authority for ordinal and identity.
- Session locks simplify per-session consistency at the cost of potential contention on hot sessions. Quantify actual throughput and p95 latency before scaling or changing concurrency control.
- Parent tuple order is not preserved by the relational edge set; confirm whether a future API needs input ordering.
- Single-owner sessions and no cross-session edges are intentionally restrictive; design membership, authorization, and a safe boundary model before extension.
- Define retention/purge and backup policy, privilege grants, immutable ingestion, authorization and operational protections before a real deployment.
- No migrations, dependencies, database creation, SQL execution or security claims are authorized by this decision document itself.

Review acceptance: agree on the documented scope, schema, cross-row invariants and responsibility boundary; then use an isolated synthetic PostgreSQL environment to implement and run the tests in the database design. PostgreSQL [constraints reference](https://www.postgresql.org/docs/current/ddl-constraints.html) informs the distinction between local checks and cross-row validation. The Phase 2 implementation is linked in the root README; this ADR does not claim database tests have passed.
