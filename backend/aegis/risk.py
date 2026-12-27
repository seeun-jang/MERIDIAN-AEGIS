"""Deterministic what-if risk labeling over declared event dependencies.

Labels are analyst-supplied hypotheses, not detection results, confirmed
contamination, a probability score, or a decision to authorize execution.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from .errors import ImpactLimitExceeded
from .provenance import MAX_IMPACT_EVENTS, MAX_RISK_SEEDS, _validate_id


POLICY_VERSION = "declared-label-union-v1"


class RiskLabel(StrEnum):
    UNTRUSTED_INPUT = "untrusted_input"
    SUSPECTED_INJECTION = "suspected_injection"
    REVIEW_REQUIRED = "review_required"


@dataclass(frozen=True, slots=True)
class RiskSeed:
    event_id: str
    label: RiskLabel

    def __post_init__(self) -> None:
        _validate_id(self.event_id)
        if not isinstance(self.label, RiskLabel):
            raise ValueError("invalid risk label")


class RiskGraph(Protocol):
    def risk_reachability(self, seed_ids: tuple[str, ...]) -> tuple[tuple[str, str], ...]: ...


def validate_seeds(seeds: tuple[RiskSeed, ...]) -> None:
    if not isinstance(seeds, tuple) or not 1 <= len(seeds) <= MAX_RISK_SEEDS:
        raise ValueError("invalid risk seed count")
    if not all(isinstance(seed, RiskSeed) for seed in seeds):
        raise ValueError("invalid risk seed")
    if len(set(seeds)) != len(seeds):
        raise ValueError("duplicate risk seed")


def analyze_risk(graph: RiskGraph, seeds: tuple[RiskSeed, ...]) -> dict:
    """Return one deterministic, request-scoped union of seed labels.

    Include direct origins and inherited labels, retaining every originating
    event per label. No writes, payloads, path enumeration, or risk scores.
    """
    validate_seeds(seeds)
    by_seed: dict[str, set[RiskLabel]] = {}
    for seed in seeds:
        by_seed.setdefault(seed.event_id, set()).add(seed.label)
    pairs = graph.risk_reachability(tuple(sorted(by_seed)))
    # Defense in depth for adapters; never silently accept incomplete origins.
    if len(pairs) > MAX_RISK_SEEDS * MAX_IMPACT_EVENTS:
        raise ImpactLimitExceeded("risk scenario limit exceeded")
    pair_set = set(pairs)
    if len(pair_set) != len(pairs) or not all((seed, seed) in pair_set for seed in by_seed):
        raise RuntimeError("invalid risk reachability")
    affected: dict[str, dict[RiskLabel, set[str]]] = {}
    for origin, event in pairs:
        if origin not in by_seed:
            raise RuntimeError("invalid risk origin")
        _validate_id(event)
        labels = affected.setdefault(event, {})
        if len(affected) > MAX_IMPACT_EVENTS:
            raise ImpactLimitExceeded("risk scenario limit exceeded")
        for label in by_seed[origin]:
            labels.setdefault(label, set()).add(origin)
    return {
        "basis": "declared_dependencies",
        "policy_version": POLICY_VERSION,
        "seed_count": len(seeds),
        "event_count": len(affected),
        "events": [
            {"event_id": event, "labels": [
                {"label": str(label), "origin_event_ids": sorted(origins),
                 "direct": event in origins}
                for label, origins in sorted(labels.items())
            ]}
            for event, labels in sorted(affected.items())
        ],
    }
