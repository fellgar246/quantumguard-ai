"""Expose the approval queue, exact revision review and audited decisions."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from pydantic import Field
from sqlalchemy.exc import OperationalError, TimeoutError

from app.access import AccessError, Principal
from app.approvals.contracts import (
    DEFAULT_TTL_HOURS,
    ApprovalBinding,
    ApprovalClaim,
    ApprovalDecision,
    ApprovalRevocation,
    ApprovalStatus,
    DecisionDenial,
    DecisionOutcome,
    Reason,
    RevisionNumber,
    StaleReason,
    TtlHours,
)
from app.approvals.store import (
    ApprovalReview,
    ApprovalState,
    decide_approval,
    list_approvals,
    read_approval,
    request_approval,
    revoke_approval,
)
from app.contracts import (
    API_PREFIX,
    Cursor,
    CursorQuery,
    decode_text_cursor,
    encode_text_cursor,
    invalid_cursor,
)
from app.migration_plans.contracts import PlanRecord
from app.migration_plans.routes import MigrationPlanValidationView, MigrationPlanView
from app.migration_plans.safety import ValidationPolicy
from app.scanner_contract import Digest
from app.scans import (
    CSRF_HEADER,
    ORIGIN_HEADER,
    SESSION_SECURITY,
    WORKSPACE_HEADER,
    UtcTime,
)

router = APIRouter(prefix=API_PREFIX, tags=["Approvals"])
WRITE_PARAMETERS = [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER]


class ApprovalRequestCommand(PlanRecord):
    revision: RevisionNumber
    plan_hash: Digest
    reason: Reason
    expires_in_hours: TtlHours = DEFAULT_TTL_HOURS


class ApprovalDecisionCommand(PlanRecord):
    outcome: DecisionOutcome
    reason: Reason
    binding_sha256: Digest = Field(description="Hash of the binding the reviewer examined.")


class ApprovalRevokeCommand(PlanRecord):
    reason: Reason
    binding_sha256: Digest


class ApprovalPermissions(PlanRecord):
    decide: bool
    decide_denial: DecisionDenial | None
    revoke: bool


class ApprovalSummary(PlanRecord):
    id: UUID
    status: ApprovalStatus
    stale_reasons: tuple[StaleReason, ...]
    plan_id: UUID
    revision: RevisionNumber
    plan_hash: Digest
    application_id: UUID
    requested_by: UUID
    requested_at: UtcTime
    expires_at: UtcTime
    decided_at: UtcTime | None
    checked_at: UtcTime


class ApprovalView(ApprovalSummary):
    binding: ApprovalBinding
    binding_sha256: Digest
    reason: Reason
    decision: ApprovalDecision | None
    revocation: ApprovalRevocation | None
    claim: ApprovalClaim | None
    permissions: ApprovalPermissions
    plan: MigrationPlanView = Field(
        description="The bound revision and the validated receipt it was requested with."
    )
    patch_preview: Literal["unavailable"] = Field(
        default="unavailable",
        description="Patch previews come from controlled remediation, which is not enabled.",
    )
    external_effect: Literal[False] = Field(
        default=False,
        description="An approval never starts remediation or any other external effect.",
    )


class ApprovalPage(PlanRecord):
    items: tuple[ApprovalSummary, ...]
    next_cursor: Cursor | None


class ApprovalQuery(CursorQuery):
    status: ApprovalStatus | None = None


def _summary_fields(state: ApprovalState) -> dict[str, object]:
    facts = state.facts
    binding = facts.binding
    return {
        "id": facts.id,
        "status": state.status,
        "stale_reasons": state.stale_reasons,
        "plan_id": binding.plan_id,
        "revision": binding.revision,
        "plan_hash": binding.plan_hash,
        "application_id": binding.application_id,
        "requested_by": binding.requested_by,
        "requested_at": binding.requested_at,
        "expires_at": binding.expires_at,
        "decided_at": facts.decision.decided_at if facts.decision else None,
        "checked_at": facts.checked_at,
    }


def bound_plan(review: ApprovalReview) -> MigrationPlanView:
    """Show the exact revision and receipt the request binds.

    Citations are shown as recorded because the bound receipt is a validation whose
    citation check passed against the run's retrieved sources.
    """
    content = review.revision.content
    stored = review.validation
    receipt = MigrationPlanValidationView(
        revision=content.revision,
        input_sha256=stored.input_sha256,
        recorded_at=stored.recorded_at,
        policy_version=stored.inputs.policy_version,
        policy_sha256=stored.inputs.policy_sha256,
        active_corpus_sha256=stored.inputs.active_corpus_sha256,
        active_matrix_version=stored.inputs.active_matrix_version,
        report=stored.report,
    )
    fields = {
        name: value
        for name, value in content
        if name not in {"schema_version", "hash_profile", "plan_id"}
    }
    return MigrationPlanView(
        **fields,
        id=content.plan_id,
        plan_hash=review.revision.plan_hash,
        status=stored.report.status,
        created_at=review.revision.metadata.created_at,
        unresolved_citation_ids=(),
        latest_validation=receipt,
    )


def approval_view(review: ApprovalReview) -> ApprovalView:
    state = review.state
    facts = state.facts
    denial = state.decide_denial
    return ApprovalView.model_validate(
        _summary_fields(state)
        | {
            "binding": facts.binding,
            "binding_sha256": facts.binding_sha256,
            "reason": facts.reason,
            "decision": facts.decision,
            "revocation": facts.revocation,
            "claim": facts.claim,
            "permissions": ApprovalPermissions(
                decide=denial is None, decide_denial=denial, revoke=state.can_revoke
            ),
            "plan": bound_plan(review),
        }
    )


def _policy(request: Request) -> ValidationPolicy | None:
    policy: ValidationPolicy | None = request.app.state.migration_plan_policy
    return policy


@contextmanager
def _service() -> Iterator[None]:
    try:
        yield
    except (OperationalError, TimeoutError):
        raise AccessError(
            503,
            "approval_unavailable",
            "The approval service is temporarily unavailable.",
        ) from None


def _queue_key(status: ApprovalStatus | None) -> str:
    return f"{API_PREFIX}/approvals?status={status or ''}"


def _position(
    cursor: str | None, principal: Principal, key: str
) -> tuple[datetime, UUID] | None:
    if cursor is None:
        return None
    position = decode_text_cursor(cursor, principal, key)
    if position is not None:
        try:
            requested_at, approval_id = position.split("/")
            return datetime.fromisoformat(requested_at), UUID(approval_id)
        except ValueError:
            pass
    raise invalid_cursor()


@router.post(
    "/migration-plans/{id}/approval-requests",
    operation_id="requestPlanApproval",
    summary="Request independent approval of the latest validated plan revision",
    status_code=201,
    openapi_extra={"security": SESSION_SECURITY, "parameters": WRITE_PARAMETERS},
)
def create_approval_request(
    id: UUID, payload: ApprovalRequestCommand, request: Request, response: Response
) -> ApprovalView:
    with _service():
        review = request_approval(
            request,
            plan_id=id,
            revision=payload.revision,
            plan_hash=payload.plan_hash,
            reason=payload.reason,
            ttl_hours=payload.expires_in_hours,
            policy=_policy(request),
        )
    response.headers["Location"] = f"{API_PREFIX}/approvals/{review.state.facts.id}"
    return approval_view(review)


@router.get(
    "/approvals",
    operation_id="listApprovals",
    summary="List approval requests in the active organization, newest first",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def get_approvals(
    request: Request, query: Annotated[ApprovalQuery, Query()]
) -> ApprovalPage:
    key = _queue_key(query.status)
    with _service():
        page = list_approvals(
            request,
            status=query.status,
            position=lambda principal: _position(query.cursor, principal, key),
            limit=query.limit,
            policy=_policy(request),
        )
    principal: Principal = request.state.principal
    next_cursor = (
        encode_text_cursor(
            f"{page.next_position[0].isoformat()}/{page.next_position[1]}",
            principal,
            key,
        )
        if page.next_position is not None
        else None
    )
    return ApprovalPage(
        items=tuple(
            ApprovalSummary.model_validate(_summary_fields(item)) for item in page.items
        ),
        next_cursor=next_cursor,
    )


@router.get(
    "/approvals/{id}",
    operation_id="readApproval",
    summary="Read an approval, its exact binding, decision facts and current eligibility",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def get_approval(id: UUID, request: Request) -> ApprovalView:
    with _service():
        review = read_approval(request, approval_id=id, policy=_policy(request))
    return approval_view(review)


@router.post(
    "/approvals/{id}/decision",
    operation_id="decideApproval",
    summary="Approve or reject a pending request as an independent reviewer",
    openapi_extra={"security": SESSION_SECURITY, "parameters": WRITE_PARAMETERS},
)
def post_decision(
    id: UUID, payload: ApprovalDecisionCommand, request: Request
) -> ApprovalView:
    with _service():
        review = decide_approval(
            request,
            approval_id=id,
            outcome=payload.outcome,
            reason=payload.reason,
            expected_binding=payload.binding_sha256,
            policy=_policy(request),
        )
    return approval_view(review)


@router.post(
    "/approvals/{id}/revoke",
    operation_id="revokeApproval",
    summary="Revoke a pending request or an approval before any later effect",
    openapi_extra={"security": SESSION_SECURITY, "parameters": WRITE_PARAMETERS},
)
def post_revocation(
    id: UUID, payload: ApprovalRevokeCommand, request: Request
) -> ApprovalView:
    with _service():
        review = revoke_approval(
            request,
            approval_id=id,
            reason=payload.reason,
            expected_binding=payload.binding_sha256,
            policy=_policy(request),
        )
    return approval_view(review)
