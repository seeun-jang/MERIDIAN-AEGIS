# MERIDIAN-AEGIS
AI agent security research platform for provenance tracking, risk analysis, and policy enforcement.

## Provenance lineage prototype

The first backend increment provides an in-memory directed acyclic graph (DAG) of explicit event dependencies. A source represents external data; an agent or tool event identifies the previously registered events from which it derives. This is a metadata-only model: use opaque, non-sensitive IDs, never prompts, documents, credentials, or other raw payloads.

Requirements: Python 3.12; no third-party dependencies.

Run the tests from the repository root:

```shell
python -m unittest discover -s tests -v
```

Example:

```python
from backend.aegis import EventKind, ProvenanceEvent, ProvenanceGraph

graph = ProvenanceGraph()
graph.add(ProvenanceEvent("document-1", EventKind.SOURCE))
graph.add(ProvenanceEvent("agent-step-1", EventKind.AGENT, ("document-1",)))
graph.add(ProvenanceEvent("tool-call-1", EventKind.TOOL, ("agent-step-1",)))

assert graph.source_ids("tool-call-1") == ("document-1",)
assert graph.ancestor_ids("tool-call-1") == ("agent-step-1", "document-1")
```

The append-only interface rejects duplicate event IDs, unknown parent references, source events with parents, derived events without parents, repeated parents, and self-references. Every parent must already be present, so new edges cannot introduce cycles. Queries eliminate repeated ancestors and return IDs in lexical order for reproducibility.

### Scope and limitations

- Events contain only an ID, event kind, and immutable parent IDs. Callers must generate non-sensitive IDs and provide accurate dependencies. The graph does not detect hidden information flow or authenticate event producers.
- Storage is process-local and not durable or thread-safe. There is no database, HTTP API, LLM or tool execution, policy decision, enforcement, or risk scoring yet.
- Results describe declared lineage only, not proof of actual data usage. Production integration and validation are future work.
