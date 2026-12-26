"""Stable domain errors for persistent event registration."""


class EventConflict(ValueError):
    """The event already exists, the session is closed, or capacity is exhausted."""


class InvalidEventReference(ValueError):
    """An event or one of its declared dependency references is invalid."""


class ImpactLimitExceeded(ValueError):
    """The complete impact set exceeds the supported response bound."""


class ImpactAnalysisTimeout(RuntimeError):
    """The database could not complete impact analysis within its time budget."""
