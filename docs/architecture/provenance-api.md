# Phases 3A and 3B — Private provenance ingestion and analysis API

## Purpose and boundary

This API accepts **explicitly declared metadata-only event dependencies** and reads
lineage, declared downstream impact and caller-supplied risk scenarios from the existing PostgreSQL provenance store. It is a building block
for security intelligence, incident investigation and risk analysis,
not a runtime tool authorization gateway or an automatic detector of semantic
information flow.

```mermaid
flowchart LR
    A[Trusted agent client] -->|Bearer credential and metadata| B[FastAPI]
    B --> C[Credential digest to agent UUID]
    C --> D[Session-scoped store]
    D --> E[(Restricted PostgreSQL functions)]
    E --> F[Event and lineage/impact/risk results]
    B -->|Sanitized error| G[Client]
    F --> G
```

## Contract (v1)

The caller must send a pre-provisioned bearer credential in the Authorization
header. Credentials are generated with `secrets.token_hex(32)` (256 random bits),
and only their SHA-256 hex digests are configured on the service. A digest maps
to the UUID of the registered agent; UUIDs alone are not authentication. Do not
reuse a token across independent agents. Registration and session creation remain
trusted provisioning operations, not public HTTP endpoints.

| Method | Route | Success |
| --- | --- | --- |
| POST | `/v1/sessions/{session_id}/events` | 201, event metadata |
| GET | `/v1/sessions/{session_id}/events/{event_id}` | 200, event metadata |
| GET | `/v1/sessions/{session_id}/events/{event_id}/ancestors` | 200, event ID and unique transitive ancestor IDs |
| GET | `/v1/sessions/{session_id}/events/{event_id}/sources` | 200, event ID and reachable source IDs |
| GET | `/v1/sessions/{session_id}/events/{event_id}/impact` | 200, bounded downstream impact set |
| POST | `/v1/sessions/{session_id}/risk-analysis` | 200, read-only risk-label scenario |

`session_id` is a UUID. Event IDs are opaque 1–128 character identifiers matching
the existing engine's allowed alphabet. A POST accepts JSON only:

```json
{"event_id":"tool-1","kind":"tool","parent_ids":["document-1"]}
```

Register the source before its derived event. Allowed kinds: `source`,
`agent`, `tool`. Sources have no parents; derived events must have at least
one. Repeated parents, self-edges, unknown parents, duplicate event IDs and
cross-session references are rejected. Event metadata replies echo only the
accepted event ID/kind and sorted parent IDs; ancestor and source replies
contain `ancestor_ids` or `source_ids` respectively. Arrays are unique and
lexically sorted by the PostgreSQL adapter. A source is its own reachable source
but not its own ancestor.

### Downstream impact (Phase 3B-1)

Starting from a registered event, follow parent-to-child edges transitively
in the same owned session. Return a unique, lexically sorted set excluding the
seed; a leaf yields an empty array. For example:

```json
{"event_id":"document-1","affected_event_ids":["agent-1","tool-1"],"affected_count":2,"basis":"declared_dependencies"}
```

The result represents potential impact through recorded edges, not verified
causality, a contamination verdict, a risk score, or an authorization decision.
The operation is read-only, including for closed sessions. The in-memory graph
maintains a reverse adjacency index; PostgreSQL reuses the existing
session/parent index and deduplicates recursive node IDs. Migration 002 adds a
restricted function, without changing migration 001 or the stored relations.
At most 1,000 distinct descendants are returned. Larger sets fail rather than
return a truncated answer; the PostgreSQL adapter also sets a 5-second
transaction-local statement timeout for this query. The response cap does not
guarantee bounded database work or end-to-end HTTP latency. No cross-session
traversal or automatic risk detection is attempted.

### Risk label scenarios (Phase 3B-2)

A scenario declares hypotheses; it is not a stored event or policy decision.
The request body contains only a list of 1–16 distinct event/label pairs.
Allowed labels are `untrusted_input` (analyst identifies untrusted input),
`suspected_injection` (analyst suspects injection), and `review_required`
(analyst requests review). These labels carry no severity ordering and do not
imply a detected attack. Multiple labels may be assigned to one event; duplicate
pairs are rejected.

For a declared edge from `doc-1` to `tool-1`, send:

```json
{"seeds":[{"event_id":"doc-1","label":"untrusted_input"}]}
```

Response:

```json
{
  "basis":"declared_dependencies",
  "policy_version":"declared-label-union-v1",
  "seed_count":1,
  "event_count":2,
  "events":[
    {"event_id":"doc-1","labels":[{"label":"untrusted_input","origin_event_ids":["doc-1"],"direct":true}]},
    {"event_id":"tool-1","labels":[{"label":"untrusted_input","origin_event_ids":["doc-1"],"direct":false}]}
  ]
}
```

Labels follow parent-to-child edges, union at joins and retain every origin per
label; the seed is included. Distinct events, labels and origin lists are
lexically sorted. `direct` means the event is one of the supplied origins
for that label, even when it also inherits the same label from another origin.
Unreachable events are absent, not certified safe. `seed_count` counts pairs,
not unique origin IDs. Input order does not affect the result.

Migration 003 adds a STABLE, restricted read-only function: ownership,
seed existence and traversal use a single statement snapshot. It deduplicates
(origin,event) pairs instead of enumerating all possible paths. The complete
scenario is capped at 1,000 unique events **including seeds**, and at most
16,000 origin/event pairs. The adapter applies a five-second statement timeout.
Overflow, missing or inaccessible origins and timeout fail the whole scenario;
no partial result is returned. The response cap is not a worst-case execution
cost or end-to-end latency guarantee. The in-memory graph requires serialized
writes, as for the other local operations.

This POST runs analysis only and does not change graph state or persist
labels/results. It does not detect semantic information flow, prove causal
influence, estimate probabilities, block tools, or evaluate historical
execution policies.

Every route uses authenticated agent context, not a request-body agent ID.
Ownership is enforced by the existing database functions. A closed session
remains readable but not appendable. There is no API to change or delete
events. Explicit dependency declarations do not establish actual causality or
the truth of agent-supplied metadata.

### Errors and resource limits

All errors use the envelope `{"error":{"code":"...","message":"..."}}`; no
validation inputs or raw storage error text are returned.

| HTTP | Code | Meaning |
| --- | --- | --- |
| 400 | `query_not_supported` | Query parameters are not accepted |
| 401 | `unauthorized` | Missing, repeated or invalid credential |
| 404 | `not_found` | Resource unavailable (same response for foreign or absent session) |
| 405 | `method_not_allowed` | Unsupported method |
| 409 | `event_conflict` | Duplicate ID, closed session, or exhausted ordinal |
| 413 | `payload_too_large` | POST body exceeds 32 KiB |
| 415 | `unsupported_media_type` | Non-JSON or compressed content |
| 422 | `invalid_request` / `invalid_reference` | Invalid metadata/path or dependency |
| 422 | `impact_limit_exceeded` | Impact or risk scenario exceeds its 1,000-event bound; no partial result |
| 431 | `request_too_large` | Excessive request envelope |
| 503 | `storage_unavailable` | Unexpected storage failure |
| 503 | `impact_timeout` | Impact or risk query canceled by the database; no partial result |

POST permits at most 128 parent IDs and rejects duplicate JSON keys and unknown
fields. Credentials are accepted only via the Authorization header; no cookies,
CORS, docs UI, public schema or static files are served. Responses use
`Cache-Control: no-store`. These limits are application-level and do not
replace server/proxy transport limits.

## Private development startup

1. Create an isolated PostgreSQL 17 database, apply migrations 001, 002 and 003 in order through a
   trusted owner, and provision a non-owner login with membership in
   `aegis_runtime` and no additional privileges. Use synthetic data only.
2. Provision agent and session UUIDs with the existing trusted adapter.
3. Generate a unique 256-bit token per authorized agent and deliver it securely
   to the client. In the service environment set `AEGIS_RUNTIME_DSN` and
   `AEGIS_AGENT_TOKEN_DIGESTS` (a JSON object mapping lowercase SHA-256 hex
   digests to registered agent UUIDs) using a private secret-management process.
   Never put credential values, digests or DSNs in the repository, screenshots,
   chat or command history. The service refuses invalid configuration.
4. Install pinned dependencies in a private Python 3.12 virtual environment:

```shell
python -m pip install -r requirements-api.txt
python -m uvicorn backend.aegis.api:create_app_from_env --factory --host 127.0.0.1 --port 8000 --no-access-log --limit-concurrency 16
```

The server is intentionally loopback-only. Token rotation requires replacement
configuration and service restart. Use a restricted runtime DSN with connection
and statement timeouts. Do not expose this prototype to the internet. Before
remote deployment, add TLS, an operational identity/rotation lifecycle, reverse
proxy limits, resource quotas, response bounds for large ancestor/source graphs,
observability and a complete threat review. The DB login is a trusted service
credential that can supply any agent UUID; direct DB access must stay private.

## Validation

```shell
python -m pip install -r requirements-api-test.txt
python -m unittest discover -s tests -p test_api.py -v
python scripts/run_postgres_tests.py
```

The ASGI contract tests use a deterministic synthetic store only. H01–H15 use
the real restricted PostgreSQL adapter and isolated fixture; P01–P16 continue
to validate storage and constraints. Docker CI must pass separately. If Docker is unavailable, the optional native
fixture uses trusted local PostgreSQL 17 executables, a temporary randomly
allocated loopback port with SCRAM authentication, and a physical database
restart. It provisions the same restricted fixture and runs the same P/H
suite, then stops its own temporary database. Example on a Linux system with
PostgreSQL 17 installed:

```shell
python scripts/run_native_postgres_tests.py --bin-dir /usr/lib/postgresql/17/bin
```

For a relocated trusted installation, supply the matching `--share-dir`.
Never target an existing database. Test
coverage does not establish production security or measured attack resistance.
