"""Session-scoped, metadata-only PostgreSQL persistence for the trusted service."""

from collections.abc import Sequence
from uuid import UUID, uuid4

import psycopg
from psycopg import IsolationLevel

from .errors import EventConflict, InvalidEventReference, ImpactLimitExceeded, ImpactAnalysisTimeout
from .provenance import EventKind, ProvenanceEvent, _validate_id, MAX_IMPACT_EVENTS, MAX_RISK_SEEDS, validate_risk_seed_ids

IMPACT_STATEMENT_TIMEOUT_MS = 5000


class PostgresProvenanceStore:
    """Open one READ COMMITTED connection/transaction per operation.

    The supplied database credential must belong to a restricted runtime role.
    Agent UUIDs are trusted service context, not proof of authenticated identity.
    Keep DSNs private and do not put sensitive values into event or agent keys.
    """

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def _execute(self, sql: str, params: Sequence[object], *, statement_timeout_ms: int | None = None) -> list[tuple]:
        # Fixed SQL statements and bound values only. Context-manager exit commits
        # on success and rolls back on any exception, including a failed commit.
        with psycopg.connect(self._dsn) as conn:
            conn.isolation_level = IsolationLevel.READ_COMMITTED
            with conn.cursor() as cur:
                if statement_timeout_ms is not None:
                    cur.execute("SELECT set_config('statement_timeout', %s, true)",
                                (f"{statement_timeout_ms}ms",))
                cur.execute(sql, params)
                return cur.fetchall()

    def register_agent(self, agent_key: str) -> UUID:
        """Register a fresh agent; a duplicate key is an explicit conflict."""
        try:
            _validate_id(agent_key)
        except ValueError:
            raise ValueError("invalid agent key") from None
        try:
            return self._execute(
                "SELECT aegis.register_agent(%s::uuid, %s::text)",
                (uuid4(), agent_key),
            )[0][0]
        except psycopg.errors.UniqueViolation:
            raise ValueError("duplicate agent ID or key") from None

    def create_session(self, agent_id: UUID) -> UUID:
        """Create a session for an existing agent."""
        _require_uuid(agent_id)
        try:
            return self._execute(
                "SELECT aegis.create_session(%s::uuid, %s::uuid)",
                (agent_id, uuid4()),
            )[0][0]
        except psycopg.errors.InsufficientPrivilege:
            raise PermissionError("agent unavailable") from None
        except psycopg.errors.UniqueViolation:
            raise ValueError("duplicate session ID") from None

    def close_session(self, agent_id: UUID, session_id: UUID) -> None:
        """Idempotently close an owned session; reads remain available."""
        _require_uuid(agent_id)
        _require_uuid(session_id)
        try:
            self._execute(
                "SELECT aegis.close_session(%s::uuid, %s::uuid)",
                (agent_id, session_id),
            )
        except psycopg.errors.InsufficientPrivilege:
            raise PermissionError("session unavailable") from None

    def graph(self, agent_id: UUID, session_id: UUID) -> "PostgresProvenanceGraph":
        """Bind context; ownership is checked by every database operation."""
        _require_uuid(agent_id)
        _require_uuid(session_id)
        return PostgresProvenanceGraph(self, agent_id, session_id)


def _require_uuid(value: UUID) -> None:
    if not isinstance(value, UUID):
        raise ValueError("agent and session IDs must be UUID instances")


class PostgresProvenanceGraph:
    """Persistent graph compatible with the in-memory add/get/lineage interface.

    PostgreSQL stores dependencies as a set; get returns lexical parent order.
    """

    def __init__(
        self, store: PostgresProvenanceStore, agent_id: UUID, session_id: UUID
    ) -> None:
        self._store = store
        self._agent_id = agent_id
        self._session_id = session_id

    def add(self, event: ProvenanceEvent) -> None:
        if not isinstance(event, ProvenanceEvent):
            raise TypeError("event must be a ProvenanceEvent")
        try:
            self._store._execute(
                "SELECT aegis.append_event(%s::uuid, %s::uuid, %s::text, %s::text, %s::text[])",
                (
                    self._agent_id,
                    self._session_id,
                    event.event_id,
                    event.kind.value,
                    list(event.parent_ids),
                ),
            )
        except psycopg.errors.InsufficientPrivilege:
            raise PermissionError("session unavailable") from None
        except psycopg.errors.UniqueViolation:
            raise EventConflict("duplicate event ID") from None
        except (
            psycopg.errors.InvalidParameterValue,
            psycopg.errors.ObjectNotInPrerequisiteState,
            psycopg.errors.NumericValueOutOfRange,
        ) as exc:
            # Never expose raw database input values in the public exception.
            messages = {
                "22023": "invalid event or unknown parent IDs",
                "55000": "session closed",
                "22003": "ordinal exhausted",
            }
            error = InvalidEventReference if exc.sqlstate == "22023" else EventConflict
            raise error(messages[exc.sqlstate]) from None

    def _read(self, sql: str, event_id: str, *, statement_timeout_ms: int | None = None) -> list[tuple]:
        _validate_id(event_id)
        try:
            return self._store._execute(sql, (self._agent_id, self._session_id, event_id),
                                        statement_timeout_ms=statement_timeout_ms)
        except psycopg.errors.InsufficientPrivilege:
            raise PermissionError("session unavailable") from None
        except psycopg.errors.NoDataFound:
            raise KeyError(event_id) from None

    def get(self, event_id: str) -> ProvenanceEvent:
        event_id, kind, parents = self._read(
            "SELECT * FROM aegis.get_event(%s::uuid, %s::uuid, %s::text)",
            event_id,
        )[0]
        return ProvenanceEvent(event_id, EventKind(kind), tuple(sorted(parents)))

    def ancestor_ids(self, event_id: str) -> tuple[str, ...]:
        return tuple(sorted(
            row[0]
            for row in self._read(
                "SELECT * FROM aegis.ancestor_ids(%s::uuid, %s::uuid, %s::text)",
                event_id,
            )
        ))

    def source_ids(self, event_id: str) -> tuple[str, ...]:
        return tuple(sorted(
            row[0]
            for row in self._read(
                "SELECT * FROM aegis.source_ids(%s::uuid, %s::uuid, %s::text)",
                event_id,
            )
        ))

    def descendant_ids(self, event_id: str) -> tuple[str, ...]:
        try:
            rows = self._read(
                "SELECT * FROM aegis.descendant_ids(%s::uuid, %s::uuid, %s::text)",
                event_id, statement_timeout_ms=IMPACT_STATEMENT_TIMEOUT_MS,
            )
        except psycopg.errors.QueryCanceled:
            raise ImpactAnalysisTimeout("impact analysis timed out") from None
        except psycopg.Error as exc:
            if exc.sqlstate == "P1001":
                raise ImpactLimitExceeded("impact limit exceeded") from None
            raise
        if len(rows) > MAX_IMPACT_EVENTS:
            raise ImpactLimitExceeded("impact limit exceeded")
        return tuple(sorted(row[0] for row in rows))

    def risk_reachability(self, seed_ids: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
        """One bounded, ownership-checked database snapshot for all origins."""
        validate_risk_seed_ids(seed_ids)
        try:
            rows = self._store._execute(
                "SELECT * FROM aegis.risk_reachability(%s::uuid, %s::uuid, %s::text[])",
                (self._agent_id, self._session_id, list(seed_ids)),
                statement_timeout_ms=IMPACT_STATEMENT_TIMEOUT_MS,
            )
        except psycopg.errors.InsufficientPrivilege:
            raise PermissionError("session unavailable") from None
        except psycopg.errors.NoDataFound:
            raise KeyError("event unavailable") from None
        except psycopg.errors.QueryCanceled:
            raise ImpactAnalysisTimeout("risk analysis timed out") from None
        except psycopg.Error as exc:
            if exc.sqlstate == "P1001":
                raise ImpactLimitExceeded("risk scenario limit exceeded") from None
            if exc.sqlstate == "22023":
                raise InvalidEventReference("invalid risk seed IDs") from None
            raise
        if len(rows) > MAX_RISK_SEEDS * MAX_IMPACT_EVENTS:
            raise ImpactLimitExceeded("risk scenario limit exceeded")
        if len({event for _, event in rows}) > MAX_IMPACT_EVENTS:
            raise ImpactLimitExceeded("risk scenario limit exceeded")
        return tuple(sorted(rows))
