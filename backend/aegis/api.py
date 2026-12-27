"""Private, metadata-only HTTP ingestion and explicit lineage queries.

The trusted service maps high-entropy bearer credentials to pre-provisioned
agent IDs. PostgreSQL checks ownership on every operation. This is not a
public authentication service and does not enforce AI tool execution.
"""

from collections.abc import Mapping
from hashlib import sha256
from hmac import compare_digest
import json
import os
import re
from typing import Annotated, Literal, Protocol
from uuid import UUID

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.requests import ClientDisconnect

from .errors import EventConflict, InvalidEventReference, ImpactLimitExceeded, ImpactAnalysisTimeout
from .provenance import EventKind, ProvenanceEvent, _validate_id, MAX_RISK_SEEDS
from .risk import RiskLabel, RiskSeed, analyze_risk, validate_seeds


MAX_BODY_BYTES = 32768
MAX_PARENTS = 128
ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"
EventID = Annotated[str, Field(min_length=1, max_length=128, pattern=ID_PATTERN)]
TOKEN_PATTERN = re.compile(r"[0-9a-f]{64}")


class Graph(Protocol):
    def add(self, event: ProvenanceEvent) -> None: ...
    def get(self, event_id: str) -> ProvenanceEvent: ...
    def ancestor_ids(self, event_id: str) -> tuple[str, ...]: ...
    def source_ids(self, event_id: str) -> tuple[str, ...]: ...
    def descendant_ids(self, event_id: str) -> tuple[str, ...]: ...
    def risk_reachability(self, seed_ids: tuple[str, ...]) -> tuple[tuple[str, str], ...]: ...


class Store(Protocol):
    def graph(self, agent_id: UUID, session_id: UUID) -> Graph: ...


class EventInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    event_id: EventID
    kind: Literal["source", "agent", "tool"]
    parent_ids: list[EventID] = Field(default_factory=list, max_length=MAX_PARENTS)

    def as_event(self) -> ProvenanceEvent:
        return ProvenanceEvent(self.event_id, EventKind(self.kind), tuple(self.parent_ids))


class RiskSeedInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    event_id: EventID
    label: Literal["untrusted_input", "suspected_injection", "review_required"]


class RiskInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    seeds: list[RiskSeedInput] = Field(min_length=1, max_length=MAX_RISK_SEEDS)

    def as_seeds(self) -> tuple[RiskSeed, ...]:
        seeds = tuple(RiskSeed(s.event_id, RiskLabel(s.label)) for s in self.seeds)
        validate_seeds(seeds)
        return seeds


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        self.status, self.code, self.message = status, code, message


def invalid_request() -> ApiError:
    return ApiError(422, "invalid_request", "Invalid request.")


def not_found() -> ApiError:
    return ApiError(404, "not_found", "Resource unavailable.")


def error_response(error: ApiError) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if error.status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    return JSONResponse(
        {"error": {"code": error.code, "message": error.message}},
        status_code=error.status, headers=headers,
    )


def validated_credentials(credentials: Mapping[str, UUID]) -> tuple[tuple[str, UUID], ...]:
    if not credentials or len(credentials) > 1024:
        raise ValueError("Configure between 1 and 1024 agent credential digests.")
    result = []
    for digest, agent_id in credentials.items():
        if not isinstance(digest, str) or not TOKEN_PATTERN.fullmatch(digest):
            raise ValueError("Invalid agent credential configuration.")
        if not isinstance(agent_id, UUID):
            raise ValueError("Invalid agent credential configuration.")
        result.append((digest, agent_id))
    return tuple(result)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON member.")
        result[key] = value
    return result


def create_app(store: Store, credentials: Mapping[str, UUID]) -> FastAPI:
    """Build with trusted configuration; no caller can select their own agent."""
    entries = validated_credentials(credentials)
    app = FastAPI(
        title="AEGIS Provenance API", version="0.1.0",
        debug=False, docs_url=None, redoc_url=None, openapi_url=None,
        redirect_slashes=False,
    )

    @app.middleware("http")
    async def bound_envelope(request: Request, call_next):
        scope = request.scope
        # No endpoint accepts query parameters. Reject them before framework
        # parameter extraction, and bound the request envelope as defense in depth.
        if scope.get("query_string"):
            return error_response(ApiError(400, "query_not_supported", "Query parameters are not supported."))
        headers = scope["headers"]
        if (len(scope.get("path", "")) > 512 or len(headers) > 64 or
                sum(len(k) + len(v) for k, v in headers) > 16384):
            return error_response(ApiError(431, "request_too_large", "Request envelope too large."))
        if len(request.headers.getlist("content-length")) > 1 or len(request.headers.getlist("content-type")) > 1:
            return error_response(invalid_request())
        return await call_next(request)

    @app.exception_handler(ApiError)
    async def handle_error(request: Request, exc: ApiError):
        return error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def handle_validation(request: Request, exc: RequestValidationError):
        # Never return validation inputs, tokens, identifiers, or raw DB details.
        return error_response(invalid_request())

    @app.exception_handler(HTTPException)
    async def handle_http(request: Request, exc: HTTPException):
        if exc.status_code == 404:
            return error_response(not_found())
        if exc.status_code == 405:
            result = error_response(ApiError(405, "method_not_allowed", "Method not allowed."))
            if exc.headers and "Allow" in exc.headers:
                result.headers["Allow"] = exc.headers["Allow"]
            return result
        return error_response(ApiError(exc.status_code, "request_failed", "Request failed."))

    def authenticate(request: Request) -> UUID:
        values = request.headers.getlist("authorization")
        if len(values) == 1:
            parts = values[0].split(" ")
            if len(parts) == 2 and parts[0].lower() == "bearer" and TOKEN_PATTERN.fullmatch(parts[1]):
                supplied = sha256(parts[1].encode("ascii")).hexdigest()
                agent = None
                for digest, agent_id in entries:
                    if compare_digest(digest, supplied):
                        agent = agent_id
                if agent is not None:
                    return agent
        raise ApiError(401, "unauthorized", "Authentication required.")

    async def read_json(request: Request):
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise ApiError(415, "unsupported_media_type", "Expected application/json.")
        if request.headers.get("content-encoding", "identity").lower() != "identity":
            raise ApiError(415, "unsupported_media_type", "Content encoding not supported.")
        size = request.headers.get("content-length")
        if size is not None:
            if not size.isascii() or not size.isdecimal() or len(size) > 10:
                raise invalid_request()
            if int(size) > MAX_BODY_BYTES:
                raise ApiError(413, "payload_too_large", "Request body too large.")
        body = bytearray()
        try:
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY_BYTES:
                    raise ApiError(413, "payload_too_large", "Request body too large.")
                body.extend(chunk)
            if size is not None and len(body) != int(size):
                raise invalid_request()
            return json.loads(body.decode("utf-8"), object_pairs_hook=unique_object)
        except (UnicodeError, ValueError, ValidationError, RecursionError, ClientDisconnect):
            raise invalid_request() from None

    async def read_event(request: Request) -> ProvenanceEvent:
        data = await read_json(request)
        try:
            return EventInput.model_validate(data).as_event()
        except (ValueError, ValidationError):
            raise invalid_request() from None

    async def read_risk(request: Request) -> tuple[RiskSeed, ...]:
        data = await read_json(request)
        try:
            return RiskInput.model_validate(data).as_seeds()
        except (ValueError, ValidationError):
            raise invalid_request() from None

    def call_graph(agent_id: UUID, session_id: UUID, action: str, value):
        try:
            graph = store.graph(agent_id, session_id)
            if action == "add":
                graph.add(value)
                return value
            if action == "risk":
                return analyze_risk(graph, value)
            _validate_id(value)
            if action == "get":
                return graph.get(value)
            if action == "ancestors":
                return graph.ancestor_ids(value)
            if action == "sources":
                return graph.source_ids(value)
            if action == "impact":
                return graph.descendant_ids(value)
            raise RuntimeError("unknown graph action")
        except (PermissionError, KeyError):
            raise not_found() from None
        except EventConflict:
            raise ApiError(409, "event_conflict", "Event cannot be registered.") from None
        except InvalidEventReference:
            raise ApiError(422, "invalid_reference", "Invalid event dependency.") from None
        except ImpactLimitExceeded:
            raise ApiError(422, "impact_limit_exceeded", "Impact exceeds the supported limit.") from None
        except ImpactAnalysisTimeout:
            raise ApiError(503, "impact_timeout", "Impact analysis timed out.") from None
        except Exception:
            # Unexpected storage exceptions may contain database credentials or IDs.
            raise ApiError(503, "storage_unavailable", "Storage unavailable.") from None

    def event_json(event: ProvenanceEvent) -> dict:
        return {"event_id": event.event_id, "kind": event.kind.value,
                "parent_ids": sorted(event.parent_ids)}

    def response(data, status: int = 200) -> JSONResponse:
        return JSONResponse(data, status_code=status, headers={"Cache-Control": "no-store"})

    def validate_path(event_id: str) -> None:
        try:
            _validate_id(event_id)
        except ValueError:
            raise invalid_request() from None

    @app.post("/v1/sessions/{session_id}/events", status_code=201)
    async def add_event(session_id: UUID, request: Request, agent_id: UUID = Depends(authenticate)):
        event = await read_event(request)
        stored = await run_in_threadpool(call_graph, agent_id, session_id, "add", event)
        return response(event_json(stored), 201)

    @app.get("/v1/sessions/{session_id}/events/{event_id}")
    def get_event(session_id: UUID, event_id: str, agent_id: UUID = Depends(authenticate)):
        validate_path(event_id)
        return response(event_json(call_graph(agent_id, session_id, "get", event_id)))

    @app.get("/v1/sessions/{session_id}/events/{event_id}/ancestors")
    def ancestors(session_id: UUID, event_id: str, agent_id: UUID = Depends(authenticate)):
        validate_path(event_id)
        return response({"event_id": event_id, "ancestor_ids": list(
            call_graph(agent_id, session_id, "ancestors", event_id))})

    @app.get("/v1/sessions/{session_id}/events/{event_id}/sources")
    def sources(session_id: UUID, event_id: str, agent_id: UUID = Depends(authenticate)):
        validate_path(event_id)
        return response({"event_id": event_id, "source_ids": list(
            call_graph(agent_id, session_id, "sources", event_id))})

    @app.get("/v1/sessions/{session_id}/events/{event_id}/impact")
    def impact(session_id: UUID, event_id: str, agent_id: UUID = Depends(authenticate)):
        validate_path(event_id)
        affected = call_graph(agent_id, session_id, "impact", event_id)
        return response({"event_id": event_id, "affected_event_ids": list(affected),
                         "affected_count": len(affected), "basis": "declared_dependencies"})

    @app.post("/v1/sessions/{session_id}/risk-analysis")
    async def risk_analysis(session_id: UUID, request: Request, agent_id: UUID = Depends(authenticate)):
        seeds = await read_risk(request)
        return response(await run_in_threadpool(call_graph, agent_id, session_id, "risk", seeds))

    return app


def create_app_from_env() -> FastAPI:
    """Fail closed on invalid/missing trusted settings; never echo their values."""
    try:
        dsn = os.environ["AEGIS_RUNTIME_DSN"]
        raw = json.loads(os.environ["AEGIS_AGENT_TOKEN_DIGESTS"], object_pairs_hook=unique_object)
        if not dsn.strip() or not isinstance(raw, dict):
            raise ValueError
        credentials = {digest: UUID(value) for digest, value in raw.items()}
        validated_credentials(credentials)
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        raise RuntimeError("Invalid or missing AEGIS runtime configuration.") from None
    from .postgres import PostgresProvenanceStore
    return create_app(PostgresProvenanceStore(dsn), credentials)
