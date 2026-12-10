"""Expose reviewed migration plan revisions and deterministic validation receipts."""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import Field
from sqlalchemy.exc import OperationalError, TimeoutError

from app.access import AccessError
from app.auth import Command
from app.contracts import API_PREFIX, Snapshot
from app.integrations.provider_contract import ProviderIdentity
from app.knowledge.manifest import ManifestVersion
from app.knowledge.retrieval_contract import Citation
from app.migration_plans.contracts import (
    MAX_REVISION,
    CompatibilityCheck,
    MigrationPlanRevision,
    MigrationStep,
    Notes,
    PlanAction,
    PlanRecord,
    PlanText,
)
from app.migration_plans.generation import generate_plan, repair_plan
from app.migration_plans.safety import ValidationPolicy
from app.migration_plans.store import (
    StoredValidation,
    read_plan_review,
    record_validation,
)
from app.migration_plans.validation import ValidationReport
from app.problems import problem_contract
from app.risk.catalog import Version
from app.scanner_contract import Digest
from app.scans import (
    CSRF_HEADER,
    ORIGIN_HEADER,
    SESSION_SECURITY,
    WORKSPACE_HEADER,
    UtcTime,
)

router = APIRouter(prefix=f"{API_PREFIX}/migration-plans", tags=["Migration plans"])
logger = logging.getLogger("uvicorn.error.quantumguard.migration_plan")

RevisionNumber = Annotated[int, Field(ge=1, le=MAX_REVISION)]


class MigrationPlanValidationRequest(PlanRecord):
    revision: RevisionNumber
    plan_hash: Digest


class GenerateMigrationPlanRequest(Command):
    source_run_id: UUID


class MigrationPlanReference(PlanRecord):
    id: UUID
    revision: RevisionNumber
    plan_hash: Digest


class MigrationPlanValidationView(PlanRecord):
    revision: RevisionNumber
    input_sha256: Digest
    recorded_at: UtcTime
    policy_version: Version
    policy_sha256: Digest
    active_corpus_sha256: Digest | None
    active_matrix_version: ManifestVersion | None
    report: ValidationReport


class MigrationPlanView(PlanRecord):
    id: UUID
    tenant_id: UUID
    application_id: UUID
    repository_id: UUID | None
    snapshot_id: Snapshot
    source_run_id: UUID
    revision: RevisionNumber
    plan_hash: Digest
    status: Literal["draft", "validated", "needs_review", "blocked"]
    created_at: UtcTime
    provider: ProviderIdentity
    corpus_version: Digest
    policy_version: Version
    policy_sha256: Digest
    compatibility_matrix_version: ManifestVersion | None
    assessment_id: UUID | None
    finding_ids: tuple[Digest, ...]
    summary: PlanText = Field(repr=False)
    steps: tuple[MigrationStep, ...]
    citations: tuple[Citation, ...]
    unresolved_citation_ids: tuple[Digest, ...]
    assumptions: Notes
    unknowns: Notes
    prerequisites: Notes
    compatibility_checks: tuple[CompatibilityCheck, ...]
    test_plan: tuple[PlanAction, ...]
    rollback: tuple[PlanAction, ...]
    latest_validation: MigrationPlanValidationView | None


def _validation_view(
    revision: int, stored: StoredValidation
) -> MigrationPlanValidationView:
    return MigrationPlanValidationView(
        revision=revision,
        input_sha256=stored.input_sha256,
        recorded_at=stored.recorded_at,
        policy_version=stored.inputs.policy_version,
        policy_sha256=stored.inputs.policy_sha256,
        active_corpus_sha256=stored.inputs.active_corpus_sha256,
        active_matrix_version=stored.inputs.active_matrix_version,
        report=stored.report,
    )


@contextmanager
def _service() -> Iterator[None]:
    try:
        yield
    except (OperationalError, TimeoutError):
        raise AccessError(
            503,
            "migration_plan_unavailable",
            "The migration plan service is temporarily unavailable.",
        ) from None


def _reference(revision: MigrationPlanRevision) -> MigrationPlanReference:
    return MigrationPlanReference(
        id=revision.content.plan_id,
        revision=revision.content.revision,
        plan_hash=revision.plan_hash,
    )


@router.post(
    "",
    operation_id="generateMigrationPlan",
    summary="Create the first immutable plan revision from a completed review",
    responses=problem_contract(410),
    openapi_extra={
        "security": SESSION_SECURITY,
        "parameters": [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER],
    },
)
def create_migration_plan(
    payload: GenerateMigrationPlanRequest, request: Request
) -> MigrationPlanReference:
    policy: ValidationPolicy | None = request.app.state.migration_plan_policy
    with _service():
        revision = generate_plan(request, payload.source_run_id, policy)
    logger.info(
        "plan.generation_resolved plan_id=%s revision=%d",
        revision.content.plan_id,
        revision.content.revision,
    )
    return _reference(revision)


@router.get(
    "/{id}",
    operation_id="readMigrationPlan",
    summary="Read a migration plan revision and its latest recorded validation",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def get_migration_plan(
    id: UUID,
    request: Request,
    revision: Annotated[int | None, Query(ge=1, le=MAX_REVISION)] = None,
) -> MigrationPlanView:
    with _service():
        review = read_plan_review(request, plan_id=id, revision=revision)
    sealed = review.revision
    content = sealed.content
    published = {citation.chunk_id for citation in review.citations}
    validation = (
        _validation_view(content.revision, review.latest_validation)
        if review.latest_validation is not None
        else None
    )
    fields = {
        name: value
        for name, value in content
        if name not in {"schema_version", "hash_profile", "plan_id", "citations"}
    }
    return MigrationPlanView(
        **fields,
        id=content.plan_id,
        plan_hash=sealed.plan_hash,
        status=validation.report.status if validation is not None else "draft",
        created_at=sealed.metadata.created_at,
        citations=review.citations,
        unresolved_citation_ids=tuple(
            citation.chunk_id
            for citation in content.citations
            if citation.chunk_id not in published
        ),
        latest_validation=validation,
    )


@router.post(
    "/{id}/validate",
    operation_id="validateMigrationPlan",
    summary="Validate the specified immutable migration plan revision",
    openapi_extra={
        "security": SESSION_SECURITY,
        "parameters": [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER],
    },
)
def validate_migration_plan(
    id: UUID, payload: MigrationPlanValidationRequest, request: Request
) -> MigrationPlanValidationView:
    policy: ValidationPolicy | None = request.app.state.migration_plan_policy
    with _service():
        stored = record_validation(
            request,
            plan_id=id,
            revision=payload.revision,
            policy=policy,
            expected_plan_hash=payload.plan_hash,
        )
    logger.info(
        "plan.validated plan_id=%s revision=%d status=%s",
        id,
        payload.revision,
        stored.report.status,
    )
    return _validation_view(payload.revision, stored)


@router.post(
    "/{id}/repair",
    operation_id="repairMigrationPlan",
    summary="Append a repaired revision using the recorded validation and review evidence",
    responses=problem_contract(410),
    openapi_extra={
        "security": SESSION_SECURITY,
        "parameters": [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER],
    },
)
def repair_migration_plan(
    id: UUID, payload: MigrationPlanValidationRequest, request: Request
) -> MigrationPlanReference:
    policy: ValidationPolicy | None = request.app.state.migration_plan_policy
    with _service():
        revision = repair_plan(
            request,
            plan_id=id,
            revision=payload.revision,
            plan_hash=payload.plan_hash,
            policy=policy,
        )
    logger.info(
        "plan.repair_resolved plan_id=%s revision=%d", id, revision.content.revision
    )
    return _reference(revision)
