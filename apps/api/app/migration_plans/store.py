"""Persist sealed revisions and run deterministic validation in a scoped transaction."""

from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Request
from pydantic import Field
from sqlalchemy import RowMapping, text
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, authorized, not_found
from app.agents.contracts import InventoryEvidence, RunState
from app.knowledge.embeddings import MOCK_PROFILE
from app.knowledge.manifest import ManifestVersion
from app.knowledge.retrieval import RANKING_VERSION
from app.knowledge.retrieval_contract import Citation
from app.migration_plans.contracts import (
    MigrationPlanContent,
    MigrationPlanRevision,
    PlanRecord,
    RevisionMetadata,
    canonical_plan_bytes,
)
from app.migration_plans.safety import VALIDATOR_PROFILE, ValidationPolicy
from app.migration_plans.validation import (
    ValidationContext,
    ValidationReport,
    retrieved_citations,
    validate_plan,
)
from app.risk.catalog import Version, content_digest
from app.scanner_contract import Digest
from app.scans import UtcTime


class ValidationInputs(PlanRecord):
    profile: str
    checkpoint_revision: Annotated[int, Field(ge=0)]
    active_corpus_sha256: Digest | None
    active_matrix_version: ManifestVersion | None
    policy_version: Version
    policy_sha256: Digest

    def digest(self) -> str:
        return content_digest(self.model_dump(mode="json"))


@dataclass(frozen=True)
class StoredValidation:
    input_sha256: str
    inputs: ValidationInputs
    report: ValidationReport
    recorded_at: UtcTime


@dataclass(frozen=True)
class StoredPlanReview:
    revision: MigrationPlanRevision
    citations: tuple[Citation, ...]
    latest_validation: StoredValidation | None


def save_revision(
    request: Request, content: MigrationPlanContent
) -> MigrationPlanRevision:
    """Insert one ordinal for the source run or return its exact stored replay."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        return insert_revision(session, principal, content)


def insert_revision(
    session: Session, principal: Principal, content: MigrationPlanContent
) -> MigrationPlanRevision:
    """Append content inside an already authorized transaction."""
    content = MigrationPlanContent.model_validate_json(content.model_dump_json())
    if content.tenant_id != principal.organization_id:
        raise not_found()
    _require_source(session, content)
    require_repository_grant(session, content)
    if content.revision > 1:
        parent = revision_row(session, principal, content.plan_id, content.revision - 1)
        if parent is None or (
            parent["application_id"],
            parent["source_run_id"],
        ) != (
            content.application_id,
            content.source_run_id,
        ):
            raise AccessError(
                409,
                "revision_parent_conflict",
                "The preceding plan revision is unavailable.",
            )
    payload = canonical_plan_bytes(content)
    # The foreign-key targets also have unique indexes over this revision's identity.
    # A concurrent replay can meet any of them before we read back the winning row.
    row = (
        session.execute(
            text("""
            INSERT INTO quantumguard.migration_plan_revisions
                (organization_id, plan_id, revision, application_id, source_run_id,
                 repository_id, snapshot, content, plan_hash)
            VALUES (:tenant_id, :plan_id, :revision, :application_id, :source_run_id,
                :repository_id, :snapshot_id, :payload, 'sha256:' || encode(sha256(:payload), 'hex'))
            ON CONFLICT DO NOTHING
            RETURNING *
        """),
            content.model_dump(
                include={
                    "tenant_id",
                    "plan_id",
                    "revision",
                    "application_id",
                    "source_run_id",
                    "repository_id",
                    "snapshot_id",
                }
            )
            | {"payload": payload},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        row = revision_row(session, principal, content.plan_id, content.revision)
        if row is None:
            raise not_found()
        if row["content"] != payload:
            raise AccessError(
                409,
                "revision_conflict",
                "This ordinal already has different immutable content.",
            )
    return decode_revision(row)


def read_revision(
    request: Request, *, plan_id: UUID, revision: int | None = None
) -> MigrationPlanRevision:
    """Read a specific revision or the latest one visible to the source run actor."""
    with authorized(request) as (session, principal):
        row = revision_row(session, principal, plan_id, revision)
        if row is None:
            raise not_found()
        return decode_revision(row)


def read_plan_review(
    request: Request, *, plan_id: UUID, revision: int | None = None
) -> StoredPlanReview:
    """Read one sealed revision and the evidence and result available to its actor."""
    with authorized(request) as (session, principal):
        row = revision_row(session, principal, plan_id, revision)
        if row is None:
            raise not_found()
        sealed = decode_revision(row)
        plan = sealed.content
        _, run = _read_checkpoint(session, plan)
        retrieved = retrieved_citations(run, plan.corpus_version)
        citations = tuple(
            citation
            for citation in plan.citations
            if (matching := retrieved.get(citation.chunk_id))
            and all(item == citation for item in matching)
        )
        result = validation_row(session, principal, plan_id, plan.revision, None)
        return StoredPlanReview(
            sealed,
            citations,
            decode_validation(result) if result is not None else None,
        )


def record_validation(
    request: Request,
    *,
    plan_id: UUID,
    revision: int,
    policy: ValidationPolicy | None,
    expected_plan_hash: str | None = None,
) -> StoredValidation:
    """Bind a backend validation to the revision and the exact evidence available to it."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        row = revision_row(session, principal, plan_id, revision)
        if row is None:
            raise not_found()
        sealed = decode_revision(row)
        plan = sealed.content
        require_repository_grant(session, plan)
        checkpoint, run = _read_checkpoint(session, plan)
        if plan.repository_id is None and not any(
            isinstance(item, InventoryEvidence) and item.snapshot == plan.snapshot_id
            for item in run.evidence
        ):
            raise not_found()
        if expected_plan_hash is not None and expected_plan_hash != sealed.plan_hash:
            raise AccessError(
                409, "revision_conflict", "The plan hash does not match this revision."
            )
        if policy is None:
            raise AccessError(
                503,
                "validation_policy_unavailable",
                "The validation policy is unavailable.",
            )
        inputs = validation_inputs(session, checkpoint, policy)
        fingerprint = inputs.digest()
        previous = validation_row(session, principal, plan_id, revision, fingerprint)
        if previous is not None:
            return decode_validation(previous)
        report = validate_plan(
            sealed.model_dump_json(),
            ValidationContext(
                run=run,
                snapshot_id=plan.snapshot_id,
                repository_id=plan.repository_id,
                active_corpus_sha256=inputs.active_corpus_sha256,
                active_matrix_version=inputs.active_matrix_version,
                policy=policy,
            ),
        )
        saved = (
            session.execute(
                text("""
                INSERT INTO quantumguard.migration_plan_validations
                    (organization_id, plan_id, revision, source_run_id, plan_hash, checkpoint_revision,
                     inputs, input_sha256, outcome, report)
                VALUES (:org, :plan, :revision, :run, :hash, :checkpoint,
                    CAST(:inputs AS jsonb), :fingerprint, :outcome, CAST(:report AS jsonb))
                ON CONFLICT (organization_id, plan_id, revision, input_sha256) DO NOTHING
                RETURNING *, report::text AS report_json
            """),
                {
                    "org": principal.organization_id,
                    "plan": plan_id,
                    "revision": revision,
                    "run": plan.source_run_id,
                    "hash": sealed.plan_hash,
                    "checkpoint": checkpoint,
                    "inputs": inputs.model_dump_json(),
                    "fingerprint": fingerprint,
                    "outcome": report.status,
                    "report": report.model_dump_json(exclude_computed_fields=True),
                },
            )
            .mappings()
            .one_or_none()
        )
        if saved is None:
            saved = validation_row(session, principal, plan_id, revision, fingerprint)
        if saved is None:
            raise not_found()
        result = decode_validation(saved)
        if result.inputs != inputs or result.report != report:
            raise RuntimeError("Stored validation differs for identical inputs.")
        return result


def validation_inputs(
    session: Session, checkpoint: int, policy: ValidationPolicy
) -> ValidationInputs:
    pins = (
        session.execute(
            text("""
            SELECT corpus_sha256, matrix_version FROM quantumguard.migration_plan_active_evidence(
                CAST(:profile AS jsonb), :ranking)
        """),
            {"profile": MOCK_PROFILE.model_dump_json(), "ranking": RANKING_VERSION},
        )
        .mappings()
        .one_or_none()
    )
    if pins is None:
        raise AccessError(401, "session_required", "Sign in to continue.")
    return ValidationInputs(
        profile=VALIDATOR_PROFILE,
        checkpoint_revision=checkpoint,
        active_corpus_sha256=pins["corpus_sha256"],
        active_matrix_version=pins["matrix_version"],
        policy_version=policy.version,
        policy_sha256=policy.digest(),
    )


def read_validation(
    request: Request, *, plan_id: UUID, revision: int, input_sha256: str | None = None
) -> StoredValidation:
    """Read a previous validation or the latest recorded result for this ordinal."""
    with authorized(request) as (session, principal):
        row = validation_row(session, principal, plan_id, revision, input_sha256)
        if row is None:
            raise not_found()
        return decode_validation(row)


def require_plan_writer(principal: Principal) -> None:
    if principal.role not in {"admin", "analyst"}:
        raise AccessError(
            403, "role_denied", "This action requires an administrator or analyst."
        )


def _require_source(session: Session, plan: MigrationPlanContent) -> None:
    if (
        session.scalar(
            text("""
            SELECT 1 FROM quantumguard.agent_runs
            WHERE organization_id = :org AND application_id = :app AND id = :run
        """),
            {
                "org": plan.tenant_id,
                "app": plan.application_id,
                "run": plan.source_run_id,
            },
        )
        is None
    ):
        raise not_found()


def require_repository_grant(session: Session, plan: MigrationPlanContent) -> None:
    if plan.repository_id is None:
        return
    if (
        session.scalar(
            text("""
            SELECT 1 FROM quantumguard.authorizations
            WHERE organization_id = :org AND application_id = :app AND repository_id = :repo
              AND snapshot = :snapshot AND revoked_at IS NULL AND expires_at > statement_timestamp()
            LIMIT 1 FOR SHARE
        """),
            {
                "org": plan.tenant_id,
                "app": plan.application_id,
                "repo": plan.repository_id,
                "snapshot": plan.snapshot_id,
            },
        )
        is None
    ):
        raise not_found()


def _read_checkpoint(
    session: Session, plan: MigrationPlanContent
) -> tuple[int, RunState]:
    return source_checkpoint(
        session, plan.tenant_id, plan.source_run_id, plan.application_id
    )


def source_checkpoint(
    session: Session,
    organization_id: UUID,
    run_id: UUID,
    application_id: UUID | None = None,
) -> tuple[int, RunState]:
    row = (
        session.execute(
            text("""
            SELECT checkpoint.revision, checkpoint.state::text AS state
            FROM quantumguard.agent_runs AS run
            JOIN quantumguard.agent_checkpoints AS checkpoint ON
                (checkpoint.organization_id, checkpoint.run_id, checkpoint.revision) =
                (run.organization_id, run.id, run.revision)
            WHERE run.organization_id = :org AND run.id = :run
              AND (CAST(:app AS uuid) IS NULL OR run.application_id = :app)
        """),
            {
                "org": organization_id,
                "app": application_id,
                "run": run_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise not_found()
    return row["revision"], RunState.model_validate_json(row["state"])


def revision_row(
    session: Session, principal: Principal, plan_id: UUID, revision: int | None
) -> RowMapping | None:
    return (
        session.execute(
            text("""
            SELECT * FROM quantumguard.migration_plan_revisions
            WHERE organization_id = :org AND plan_id = :plan
              AND (CAST(:revision AS integer) IS NULL OR revision = :revision)
            ORDER BY revision DESC LIMIT 1
        """),
            {"org": principal.organization_id, "plan": plan_id, "revision": revision},
        )
        .mappings()
        .one_or_none()
    )


def validation_row(
    session: Session,
    principal: Principal,
    plan_id: UUID,
    revision: int,
    fingerprint: str | None,
) -> RowMapping | None:
    return (
        session.execute(
            text("""
            SELECT *, report::text AS report_json FROM quantumguard.migration_plan_validations
            WHERE organization_id = :org AND plan_id = :plan AND revision = :revision
              AND (CAST(:fingerprint AS text) IS NULL OR input_sha256 = :fingerprint)
            ORDER BY recorded_at DESC, input_sha256 DESC LIMIT 1
        """),
            {
                "org": principal.organization_id,
                "plan": plan_id,
                "revision": revision,
                "fingerprint": fingerprint,
            },
        )
        .mappings()
        .one_or_none()
    )


def decode_revision(row: RowMapping) -> MigrationPlanRevision:
    content = MigrationPlanContent.model_validate_json(row["content"])
    if (
        content.tenant_id != row["organization_id"]
        or content.plan_id != row["plan_id"]
        or content.revision != row["revision"]
        or content.application_id != row["application_id"]
        or content.source_run_id != row["source_run_id"]
        or content.repository_id != row["repository_id"]
        or content.snapshot_id != row["snapshot"]
        or canonical_plan_bytes(content) != row["content"]
    ):
        raise RuntimeError(
            "Stored revision content differs from its canonical identity or scope."
        )
    return MigrationPlanRevision(
        content=content,
        plan_hash=row["plan_hash"],
        metadata=RevisionMetadata(created_at=row["created_at"]),
    )


def decode_validation(row: RowMapping) -> StoredValidation:
    inputs = ValidationInputs.model_validate(row["inputs"])
    report = ValidationReport.model_validate_json(row["report_json"])
    if (
        inputs.digest() != row["input_sha256"]
        or inputs.checkpoint_revision != row["checkpoint_revision"]
        or report.plan_hash != row["plan_hash"]
        or report.status != row["outcome"]
    ):
        raise RuntimeError(
            "Stored validation differs from its canonical inputs or outcome."
        )
    return StoredValidation(row["input_sha256"], inputs, report, row["recorded_at"])
