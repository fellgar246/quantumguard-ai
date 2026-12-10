"""Initiate and inspect authorized migration reviews."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated, Literal
from uuid import NAMESPACE_URL, UUID, uuid5

from fastapi import APIRouter, Header, Request, Response
from pydantic import Field, StringConstraints
from sqlalchemy import text
from sqlalchemy.exc import OperationalError, TimeoutError

from app.access import AccessError
from app.agents.checkpoints import Checkpoint, read_run
from app.agents.contracts import (
    AbstentionReason,
    ApplicationCall,
    CompatibilityCall,
    FindingsCall,
    InventoryCall,
    LibraryVersion,
    SearchCall,
    SearchEvidence,
    TLSCall,
    ToolCall,
)
from app.agents.workflow import EvidencePlan, run_review, start_review
from app.auth import Command
from app.contracts import API_PREFIX
from app.database import Database
from app.integrations.provider_contract import ProviderDraft
from app.knowledge.retrieval_contract import MAX_TOP_K, Citation
from app.risk.catalog import Purpose
from app.scanner_contract import AlgorithmID, LibraryID
from app.scans import (
    CSRF_HEADER,
    ORIGIN_HEADER,
    SESSION_SECURITY,
    WORKSPACE_HEADER,
    UtcTime,
)

PREFIX = f"{API_PREFIX}/agent-runs"
router = APIRouter(prefix=PREFIX, tags=["Agent runs"])


class LibraryTarget(Command):
    library_id: LibraryID
    library_version: LibraryVersion
    algorithm_id: AlgorithmID
    purpose: Purpose


class AgentRunRequest(Command):
    application_id: UUID
    scan_id: UUID | None = None
    assessment_id: UUID | None = None
    tls_scan_id: UUID | None = None
    search_query: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)
    ] = Field(default="post-quantum cryptography migration", repr=False)
    compatibility: LibraryTarget | None = None


class AgentRunView(Command):
    id: UUID
    application_id: UUID
    status: Literal["running", "draft_ready", "abstained"]
    started_at: UtcTime
    citations: Annotated[tuple[Citation, ...], Field(max_length=MAX_TOP_K)]
    abstention_reason: AbstentionReason | None
    draft: ProviderDraft | None


def _evidence_plan(payload: AgentRunRequest) -> EvidencePlan:
    calls: list[ToolCall] = [ApplicationCall(name="get_application_context")]
    if payload.scan_id is not None:
        calls.append(
            InventoryCall(name="get_crypto_inventory", scan_id=payload.scan_id)
        )
    if payload.assessment_id is not None:
        calls.append(
            FindingsCall(name="get_risk_findings", assessment_id=payload.assessment_id)
        )
    if payload.tls_scan_id is not None:
        calls.append(
            TLSCall(name="get_tls_scan_results", tls_scan_id=payload.tls_scan_id)
        )
    calls.append(
        SearchCall(name="search_security_documents", query=payload.search_query)
    )
    if payload.compatibility is not None:
        calls.append(
            CompatibilityCall(
                name="check_library_compatibility",
                library_id=payload.compatibility.library_id,
                library_version=payload.compatibility.library_version,
                algorithm_id=payload.compatibility.algorithm_id,
                purpose=payload.compatibility.purpose,
            )
        )
    return EvidencePlan(calls=tuple(calls))


def _public_run(checkpoint: Checkpoint) -> AgentRunView:
    state = checkpoint.state
    citations = {
        citation.chunk_id: citation
        for evidence in state.evidence
        if isinstance(evidence, SearchEvidence)
        for citation in evidence.citations
    }
    return AgentRunView(
        id=state.run_id,
        application_id=state.scope.application_id,
        status=state.state
        if state.state in ("draft_ready", "abstained")
        else "running",
        started_at=state.started_at,
        citations=tuple(citations.values())[:MAX_TOP_K],
        abstention_reason=state.abstention_reason,
        draft=state.draft,
    )


@contextmanager
def _service() -> Iterator[None]:
    try:
        yield
    except (OperationalError, TimeoutError):
        raise AccessError(
            503,
            "agent_service_unavailable",
            "The agent service is temporarily unavailable.",
        ) from None


def _execute_or_read(
    request: Request, initial: Checkpoint, plan: EvidencePlan
) -> Checkpoint:
    if initial.state.state in ("draft_ready", "abstained"):
        return initial
    database: Database = request.app.state.database
    run_id = initial.state.run_id
    # Hold a separate transaction across graph commits so another POST can poll the head.
    with database.transaction() as guard:
        acquired = guard.scalar(
            text("SELECT pg_try_advisory_xact_lock(hashtextextended(:key, 20))"),
            {"key": f"agent-run:{initial.state.scope.organization_id}:{run_id}"},
        )
        if acquired is True:
            return run_review(request, run_id=run_id, plan=plan)
        return read_run(request, run_id=run_id)


@router.post(
    "",
    operation_id="startAgentRun",
    summary="Start or resume an authorized migration review",
    responses={
        200: {
            "description": "Current status of the new or existing run.",
            "headers": {
                "Location": {
                    "required": True,
                    "schema": {"type": "string", "format": "uri-reference"},
                }
            },
        },
    },
    openapi_extra={
        "security": SESSION_SECURITY,
        "parameters": [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER],
    },
)
def submit_agent_run(
    payload: AgentRunRequest,
    request: Request,
    response: Response,
    idempotency_key: Annotated[
        str,
        Header(
            alias="Idempotency-Key",
            min_length=1,
            max_length=128,
            pattern=r"^[A-Za-z0-9._~-]+$",
        ),
    ],
) -> AgentRunView:
    if request.headers.getlist("idempotency-key") != [idempotency_key]:
        raise AccessError(
            422, "validation_error", "Supply a single valid idempotency key."
        )
    plan = _evidence_plan(payload)
    with _service():
        initial = start_review(
            request,
            application_id=payload.application_id,
            submission_id=uuid5(
                NAMESPACE_URL, f"quantumguard:agent-run:{idempotency_key}"
            ),
            plan=plan,
        )
        checkpoint = _execute_or_read(request, initial, plan)
    response.headers["Location"] = f"{PREFIX}/{checkpoint.state.run_id}"
    return _public_run(checkpoint)


@router.get(
    "/{run_id}",
    operation_id="getAgentRun",
    summary="Read the current migration review status",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def get_agent_run(run_id: UUID, request: Request) -> AgentRunView:
    with _service():
        checkpoint = read_run(request, run_id=run_id)
    return _public_run(checkpoint)
