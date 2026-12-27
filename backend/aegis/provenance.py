"""Track explicit, append-only event lineage without storing event payloads."""

from dataclasses import dataclass
from enum import StrEnum
import re

from .errors import ImpactLimitExceeded

MAX_IMPACT_EVENTS = 1000
MAX_RISK_SEEDS = 16


class EventKind(StrEnum):
    """Source data or a derived agent/tool event."""

    SOURCE = "source"
    AGENT = "agent"
    TOOL = "tool"


def _validate_id(value: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value):
        raise ValueError("event IDs must be 1-128 characters using letters, digits, '.', '_', ':', or '-' and start with a letter or digit")


def validate_risk_seed_ids(seed_ids: tuple[str, ...]) -> None:
    """Bound distinct scenario origins before traversing the graph."""
    if not isinstance(seed_ids, tuple) or not 1 <= len(seed_ids) <= MAX_RISK_SEEDS:
        raise ValueError("invalid risk seed count")
    for seed in seed_ids:
        _validate_id(seed)
    if len(set(seed_ids)) != len(seed_ids):
        raise ValueError("duplicate risk seed ID")


@dataclass(frozen=True, slots=True)
class ProvenanceEvent:
    """An immutable event containing opaque IDs, not the data itself."""

    event_id: str
    kind: EventKind
    parent_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_id(self.event_id)
        if not isinstance(self.kind, EventKind):
            raise ValueError("kind must be an EventKind")
        if not isinstance(self.parent_ids, tuple):
            raise ValueError("parent_ids must be an immutable tuple")
        for parent_id in self.parent_ids:
            _validate_id(parent_id)
        if len(set(self.parent_ids)) != len(self.parent_ids):
            raise ValueError("parent IDs must be unique")
        if self.event_id in self.parent_ids:
            raise ValueError("an event cannot be its own parent")
        if self.kind is EventKind.SOURCE and self.parent_ids:
            raise ValueError("source events cannot have parents")
        if self.kind is not EventKind.SOURCE and not self.parent_ids:
            raise ValueError("derived events require at least one parent")


class ProvenanceGraph:
    """In-memory DAG; each parent must be registered before its child."""

    def __init__(self) -> None:
        self._events: dict[str, ProvenanceEvent] = {}
        self._children: dict[str, set[str]] = {}

    def add(self, event: ProvenanceEvent) -> None:
        """Register a new event, rejecting invalid references without mutation."""
        if not isinstance(event, ProvenanceEvent):
            raise TypeError("event must be a ProvenanceEvent")
        if event.event_id in self._events:
            raise ValueError(f"duplicate event ID: {event.event_id}")
        missing = tuple(parent for parent in event.parent_ids if parent not in self._events)
        if missing:
            raise ValueError(f"unknown parent IDs: {', '.join(missing)}")
        # Requiring registered parents and immutable events prevents cycles.
        self._events[event.event_id] = event
        self._children[event.event_id] = set()
        for parent in event.parent_ids:
            self._children[parent].add(event.event_id)

    def get(self, event_id: str) -> ProvenanceEvent:
        """Retrieve a registered event, raising KeyError for unknown IDs."""
        return self._events[event_id]

    def ancestor_ids(self, event_id: str) -> tuple[str, ...]:
        """Return unique transitive parent IDs in lexical order, excluding self."""
        pending = list(self.get(event_id).parent_ids)
        seen: set[str] = set()
        while pending:
            parent_id = pending.pop()
            if parent_id not in seen:
                seen.add(parent_id)
                pending.extend(self.get(parent_id).parent_ids)
        return tuple(sorted(seen))

    def source_ids(self, event_id: str) -> tuple[str, ...]:
        """Return unique reachable source IDs in lexical order, including self if a source."""
        event = self.get(event_id)
        if event.kind is EventKind.SOURCE:
            return (event_id,)
        return tuple(
            ancestor
            for ancestor in self.ancestor_ids(event_id)
            if self.get(ancestor).kind is EventKind.SOURCE
        )

    def descendant_ids(self, event_id: str) -> tuple[str, ...]:
        """Return the complete declared downstream set, excluding the seed.

        Fail rather than report a misleading partial set above the bound.
        """
        self.get(event_id)
        pending = [event_id]
        seen: set[str] = {event_id}
        while pending:
            for child in self._children[pending.pop()]:
                if child not in seen:
                    seen.add(child)
                    if len(seen) - 1 > MAX_IMPACT_EVENTS:
                        raise ImpactLimitExceeded("impact limit exceeded")
                    pending.append(child)
        seen.remove(event_id)
        return tuple(sorted(seen))


    def risk_reachability(self, seed_ids: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
        """Return sorted (origin, affected event) pairs, including origins.

        A scenario is bounded globally, not independently per origin.
        As with the other in-memory operations, callers must serialize writes.
        """
        validate_risk_seed_ids(seed_ids)
        for seed in seed_ids:
            self.get(seed)
        affected: set[str] = set(seed_ids)
        pairs: list[tuple[str, str]] = []
        for seed in sorted(seed_ids):
            reached = {seed}
            pending = [seed]
            while pending:
                current = pending.pop()
                for child in self._children[current]:
                    if child not in reached:
                        reached.add(child)
                        affected.add(child)
                        if len(affected) > MAX_IMPACT_EVENTS:
                            raise ImpactLimitExceeded("risk scenario limit exceeded")
                        pending.append(child)
            pairs.extend((seed, event) for event in sorted(reached))
        return tuple(pairs)
