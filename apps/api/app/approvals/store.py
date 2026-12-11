"""Request, decide, revoke and claim approvals inside scoped, audited transactions.

Every write takes the same advisory lock as the matching database trigger, rereads
the facts and revalidates the binding before appending. The triggers repeat the
lifecycle checks, so a missed application check fails closed instead of granting
authority.
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from fastapi import Request
from sqlalchemy import RowMapping, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, audit, authorized, not_found
from app.approvals.contracts import (
    DEFAULT_TTL_HOURS,
    OPEN_STATUSES,
    ApprovalBinding,
    ApprovalClaim,
    ApprovalDecision,
    ApprovalFacts,
    ApprovalRevocation,
    ApprovalStatus,
    DecisionDenial,
    DecisionOutcome,
    StaleReason,
    binding_hash,
    canonical_binding_bytes,
    parse_binding,
)
from app.migration_plans.contracts import MigrationPlanRevision
from app.migration_plans.safety import ValidationPolicy
from app.migration_plans.store import (
    StoredValidation,
    decode_revision,
    decode_validation,
    require_plan_writer,
    revision_row,
    source_checkpoint,
    validation_inputs,
    validation_row,
)

logger = logging.getLogger("uvicorn.error.quantumguard.approval")

FACTS_SQL = """
    SELECT request.id, request.binding, request.binding_sha256, request.reason,
        request.plan_id, request.revision, request.plan_hash, request.application_id,
        request.repository_id, request.snapshot, request.source_run_id,
        request.validation_sha256, request.requested_by, request.requested_at,
        request.expires_at,
        decision.kind AS decision_kind, decision.actor_id AS decided_by,
        decision.reason AS decision_reason, decision.occurred_at AS decided_at,
        revocation.actor_id AS revoked_by, revocation.reason AS revocation_reason,
        revocation.occurred_at AS revoked_at,
        claim.actor_id AS claimed_by, claim.occurred_at AS claimed_at, derived.status
    FROM quantumguard.approval_requests AS request
    LEFT JOIN quantumguard.approval_events AS decision
        ON (decision.organization_id, decision.approval_id) = (request.organization_id, request.id)
        AND decision.kind IN ('approved', 'rejected')
    LEFT JOIN quantumguard.approval_events AS revocation
        ON (revocation.organization_id, revocation.approval_id) = (request.organization_id, request.id)
        AND revocation.kind = 'revoked'
    LEFT JOIN quantumguard.approval_events AS claim
        ON (claim.organization_id, claim.approval_id) = (request.organization_id, request.id)
        AND claim.kind = 'claimed'
    CROSS JOIN LATERAL (
        SELECT CASE
            WHEN revocation.kind IS NOT NULL THEN 'revoked'
            WHEN decision.kind = 'rejected' THEN 'rejected'
            WHEN request.expires_at <= :checked_at THEN 'expired'
            WHEN decision.kind = 'approved' THEN 'approved'
            ELSE 'pending'
        END AS status
    ) AS derived
    WHERE request.organization_id = :org
"""
PAGE_FILTER = """
      AND (CAST(:status AS text) IS NULL OR derived.status = :status)
      AND (CAST(:after AS timestamptz) IS NULL OR (request.requested_at, request.id) < (:after, :after_id))
    ORDER BY request.requested_at DESC, request.id DESC
    LIMIT :limit
"""
SCOPE_SQL = """
    SELECT 1 FROM quantumguard.authorizations
    WHERE organization_id = :org AND application_id = :app AND repository_id = :repo
      AND snapshot = :snapshot AND revoked_at IS NULL AND expires_at > clock_timestamp()
    LIMIT 1
"""
SHARED_SCOPE_SQL = SCOPE_SQL + " FOR SHARE"



@dataclass(frozen=True)
class ApprovalState:
    """Facts plus the binding checks that were current when they were read."""

    facts: ApprovalFacts
    stale_reasons: tuple[StaleReason, ...]
    principal: Principal

    @property
    def status(self) -> ApprovalStatus:
        return self.facts.status

    @property
    def decide_denial(self) -> DecisionDenial | None:
        if self.principal.role != "admin":
            return "role_denied"
        if self.principal.user_id == self.facts.binding.requested_by:
            return "self_review_denied"
        if self.status != "pending":
            return "approval_closed"
        if self.stale_reasons:
            return "approval_stale"
        return None

    @property
    def can_revoke(self) -> bool:
        return self.status in OPEN_STATUSES and revoker_allowed(
            self.principal, self.facts.binding
        )


@dataclass(frozen=True)
class ApprovalReview:
    """An approval with the exact revision and validation receipt it binds."""

    state: ApprovalState
    revision: MigrationPlanRevision
    validation: StoredValidation


@dataclass(frozen=True)
class ApprovalPage:
    items: tuple[ApprovalState, ...]
    next_position: tuple[datetime, UUID] | None


def approval_denied(
    status: int, code: str, detail: str, approval_id: UUID | None = None
) -> AccessError:
    logger.info("approval.denied code=%s", code)
    return AccessError(status, code, detail, resource_id=approval_id)


def lock(session: Session, key: str) -> None:
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": key}
    )


def database_now(session: Session) -> datetime:
    value = session.scalar(text("SELECT clock_timestamp()"))
    if not isinstance(value, datetime):
        raise TypeError("The database clock is unavailable.")
    return value


def revoker_allowed(principal: Principal, binding: ApprovalBinding) -> bool:
    return principal.role == "admin" or (
        principal.role == "analyst" and principal.user_id == binding.requested_by
    )


def request_approval(
    request: Request,
    *,
    plan_id: UUID,
    revision: int,
    plan_hash: str,
    reason: str,
    policy: ValidationPolicy | None,
    ttl_hours: int = DEFAULT_TTL_HOURS,
) -> ApprovalReview:
    """Bind the latest validated revision to an approval request awaiting review."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        lock(session, f"approval-plan:{principal.organization_id}:{plan_id}")
        latest = revision_row(session, principal, plan_id, None)
        if latest is None or latest["revision"] < revision:
            raise not_found()
        if latest["revision"] != revision:
            if revision_row(session, principal, plan_id, revision) is None:
                raise not_found()
            raise approval_denied(
                409,
                "revision_stale",
                "A newer plan revision exists. Review and validate the latest revision.",
            )
        sealed = decode_revision(latest)
        plan = sealed.content
        if plan_hash != sealed.plan_hash:
            raise approval_denied(
                409, "revision_conflict", "The plan hash does not match this revision."
            )
        if scope_unavailable(
            session,
            plan.tenant_id,
            plan.application_id,
            plan.repository_id,
            plan.snapshot_id,
            share=True,
        ):
            raise not_found()
        fingerprint = current_validation(
            session, principal, plan.source_run_id, plan.application_id, policy
        )
        validated = validation_row(session, principal, plan_id, revision, fingerprint)
        if validated is None or decode_validation(validated).report.status != "validated":
            raise approval_denied(
                409,
                "validation_required",
                "Validate this revision with the current policy and evidence first.",
            )
        if open_request(session, principal, plan_id) is not None:
            raise approval_denied(
                409,
                "approval_active",
                "An approval request is already open for this plan.",
            )
        now = database_now(session)
        binding = ApprovalBinding.for_plan(
            plan,
            sealed.plan_hash,
            validation_sha256=fingerprint,
            requested_by=principal.user_id,
            requested_at=now,
            expires_at=now + timedelta(hours=ttl_hours),
        )
        approval_id = uuid4()
        insert(
            session,
            """
            INSERT INTO quantumguard.approval_requests
                (organization_id, id, plan_id, revision, source_run_id, plan_hash,
                 application_id, repository_id, snapshot, validation_sha256, binding,
                 binding_sha256, reason, requested_by, requested_at, expires_at)
            VALUES (:org, :id, :plan, :revision, :run, :hash, :app, :repo, :snapshot,
                :validation, :binding, :binding_sha256, :reason, :actor, :requested_at,
                :expires_at)
            """,
            {
                "org": principal.organization_id,
                "id": approval_id,
                "plan": plan_id,
                "revision": revision,
                "run": plan.source_run_id,
                "hash": sealed.plan_hash,
                "app": plan.application_id,
                "repo": plan.repository_id,
                "snapshot": plan.snapshot_id,
                "validation": fingerprint,
                "binding": canonical_binding_bytes(binding),
                "binding_sha256": binding_hash(binding),
                "reason": reason,
                "actor": principal.user_id,
                "requested_at": binding.requested_at,
                "expires_at": binding.expires_at,
            },
            conflict=("approval_active", "An approval request is already open for this plan."),
        )
        audit(session, request, "approval.requested", resource_id=approval_id)
        review = load_review(session, principal, approval_id, policy)
    logger.info("approval.requested approval_id=%s revision=%d", approval_id, revision)
    return review


def decide_approval(
    request: Request,
    *,
    approval_id: UUID,
    outcome: DecisionOutcome,
    reason: str,
    expected_binding: str,
    policy: ValidationPolicy | None,
) -> ApprovalReview:
    """Record one independent decision for a pending, current request."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        lock(session, f"approval:{principal.organization_id}:{approval_id}")
        state = load_state(session, principal, approval_id, policy)
        check_binding(state, expected_binding)
        denial = state.decide_denial
        if denial == "role_denied":
            raise approval_denied(
                403, denial, "Approval decisions require an administrator.", approval_id
            )
        if denial == "self_review_denied":
            raise approval_denied(
                403, denial, "The requester cannot review their own request.", approval_id
            )
        if denial == "approval_closed":
            raise closed(state)
        if denial == "approval_stale":
            raise approval_denied(
                409,
                denial,
                "The plan, evidence, policy or scope changed. Request a new approval.",
                approval_id,
            )
        append_event(session, principal, state, outcome, reason)
        audit(session, request, "approval.decided", resource_id=approval_id)
        decided = load_review(session, principal, approval_id, policy)
    logger.info("approval.decided approval_id=%s outcome=%s", approval_id, outcome)
    return decided


def revoke_approval(
    request: Request,
    *,
    approval_id: UUID,
    reason: str,
    expected_binding: str,
    policy: ValidationPolicy | None,
) -> ApprovalReview:
    """Withdraw a pending request or an approval before any later effect starts."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        lock(session, f"approval:{principal.organization_id}:{approval_id}")
        state = load_state(session, principal, approval_id, policy)
        check_binding(state, expected_binding)
        if not revoker_allowed(principal, state.facts.binding):
            raise approval_denied(
                403,
                "role_denied",
                "Only the requester or an administrator can revoke this approval.",
                approval_id,
            )
        if state.status not in OPEN_STATUSES:
            raise closed(state)
        append_event(session, principal, state, "revoked", reason)
        audit(session, request, "approval.revoked", resource_id=approval_id)
        revoked = load_review(session, principal, approval_id, policy)
    logger.info("approval.revoked approval_id=%s", approval_id)
    return revoked


def claim_approval(
    request: Request,
    *,
    approval_id: UUID,
    expected_binding: str,
    policy: ValidationPolicy | None,
) -> ApprovalClaim:
    """Consume a current approval once. The caller must recheck it before any effect."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        lock(session, f"approval:{principal.organization_id}:{approval_id}")
        claim = claim_in_session(
            session, request, principal, approval_id, expected_binding, policy
        )
    logger.info("approval.claimed approval_id=%s", approval_id)
    return claim


def claim_in_session(
    session: Session,
    request: Request,
    principal: Principal,
    approval_id: UUID,
    expected_binding: str,
    policy: ValidationPolicy | None,
) -> ApprovalClaim:
    """Claim inside the caller's transaction, which must hold the approval lock."""
    require_plan_writer(principal)
    state = load_state(session, principal, approval_id, policy, share=True)
    check_binding(state, expected_binding)
    if state.status != "approved":
        raise closed(state)
    if state.facts.claim is not None:
        raise approval_denied(
            409, "approval_claimed", "This approval was already claimed.", approval_id
        )
    if state.stale_reasons:
        raise approval_denied(
            409,
            "approval_stale",
            "The plan, evidence, policy or scope changed. Request a new approval.",
            approval_id,
        )
    append_event(session, principal, state, "claimed", None)
    audit(session, request, "approval.claimed", resource_id=approval_id)
    claim = load_state(session, principal, approval_id, policy).facts.claim
    if claim is None:
        raise RuntimeError("The recorded claim is unavailable.")
    return claim


def read_approval(
    request: Request, *, approval_id: UUID, policy: ValidationPolicy | None
) -> ApprovalReview:
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        return load_review(session, principal, approval_id, policy)


def list_approvals(
    request: Request,
    *,
    status: ApprovalStatus | None,
    position: Callable[[Principal], tuple[datetime, UUID] | None],
    limit: int,
    policy: ValidationPolicy | None,
) -> ApprovalPage:
    """List newest requests first, using the request ID to break ties in time."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        checked_at = database_now(session)
        start = position(principal)
        after, after_id = start if start is not None else (None, None)
        rows = (
            session.execute(
                text(FACTS_SQL + PAGE_FILTER),
                {
                    "org": principal.organization_id,
                    "checked_at": checked_at,
                    "status": status,
                    "after": after,
                    "after_id": after_id,
                    "limit": limit + 1,
                },
            )
            .mappings()
            .all()
        )
        checker = BindingChecker(session, principal, policy)
        items = tuple(
            state_from(principal, decode_facts(row, checked_at), checker)
            for row in rows[:limit]
        )
        last = items[-1].facts if items and len(rows) > limit else None
        return ApprovalPage(
            items,
            (last.binding.requested_at, last.id) if last is not None else None,
        )


class BindingChecker:
    """Compare a binding with the plan, evidence, policy and scope current now."""

    def __init__(
        self,
        session: Session,
        principal: Principal,
        policy: ValidationPolicy | None,
        *,
        share: bool = False,
    ) -> None:
        self.session = session
        self.principal = principal
        self.policy = policy
        self.share = share

    def stale_reasons(self, binding: ApprovalBinding) -> tuple[StaleReason, ...]:
        # Reviewers cannot read the author's later revisions or run, so the counts
        # come from a session-bound function that exposes only these two numbers.
        current = (
            self.session.execute(
                text("""
                SELECT latest_revision, checkpoint_revision
                FROM quantumguard.approval_plan_state(:plan, :run)
            """),
                {"plan": binding.plan_id, "run": binding.source_run_id},
            )
            .mappings()
            .one_or_none()
        )
        if current is None:
            raise not_found()
        reasons: list[StaleReason] = []
        if current["latest_revision"] != binding.revision:
            reasons.append("revision_superseded")
        if scope_unavailable(
            self.session,
            binding.tenant_id,
            binding.application_id,
            binding.repository_id,
            binding.snapshot_id,
            share=self.share,
        ):
            reasons.append("scope_unavailable")
        if self.policy is None:
            reasons.append("policy_unavailable")
        elif (
            current["checkpoint_revision"] is None
            or validation_inputs(
                self.session, current["checkpoint_revision"], self.policy
            ).digest()
            != binding.validation_sha256
        ):
            reasons.append("validation_outdated")
        return tuple(reasons)


def load_review(
    session: Session,
    principal: Principal,
    approval_id: UUID,
    policy: ValidationPolicy | None,
) -> ApprovalReview:
    state = load_state(session, principal, approval_id, policy)
    binding = state.facts.binding
    revision = revision_row(session, principal, binding.plan_id, binding.revision)
    validation = validation_row(
        session, principal, binding.plan_id, binding.revision, binding.validation_sha256
    )
    if revision is None or validation is None:
        raise not_found()
    sealed = decode_revision(revision)
    receipt = decode_validation(validation)
    if (
        sealed.plan_hash != binding.plan_hash
        or receipt.report.plan_hash != binding.plan_hash
        or receipt.report.status != "validated"
    ):
        raise RuntimeError("The bound revision or validation differs from its binding.")
    return ApprovalReview(state, sealed, receipt)


def load_state(
    session: Session,
    principal: Principal,
    approval_id: UUID,
    policy: ValidationPolicy | None,
    *,
    share: bool = False,
) -> ApprovalState:
    checked_at = database_now(session)
    row = (
        session.execute(
            text(FACTS_SQL + " AND request.id = :id"),
            {"org": principal.organization_id, "id": approval_id, "checked_at": checked_at},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise not_found()
    return state_from(
        principal,
        decode_facts(row, checked_at),
        BindingChecker(session, principal, policy, share=share),
    )


def state_from(
    principal: Principal, facts: ApprovalFacts, checker: BindingChecker
) -> ApprovalState:
    # Closed requests keep their historical facts; only open ones can become stale.
    reasons = (
        checker.stale_reasons(facts.binding) if facts.status in OPEN_STATUSES else ()
    )
    return ApprovalState(facts, reasons, principal)


def decode_facts(row: RowMapping, checked_at: datetime) -> ApprovalFacts:
    binding = parse_binding(row["binding"])
    if (
        binding_hash(binding) != row["binding_sha256"]
        or (
            binding.plan_id,
            binding.revision,
            binding.plan_hash,
            binding.source_run_id,
            binding.application_id,
            binding.repository_id,
            binding.snapshot_id,
            binding.validation_sha256,
            binding.requested_by,
            binding.requested_at,
            binding.expires_at,
        )
        != (
            row["plan_id"],
            row["revision"],
            row["plan_hash"],
            row["source_run_id"],
            row["application_id"],
            row["repository_id"],
            row["snapshot"],
            row["validation_sha256"],
            row["requested_by"],
            row["requested_at"],
            row["expires_at"],
        )
    ):
        raise RuntimeError("Stored approval differs from its canonical binding.")
    decision = (
        ApprovalDecision(
            outcome=row["decision_kind"],
            reviewer_id=row["decided_by"],
            reason=row["decision_reason"],
            decided_at=row["decided_at"],
        )
        if row["decision_kind"] is not None
        else None
    )
    revocation = (
        ApprovalRevocation(
            revoked_by=row["revoked_by"],
            reason=row["revocation_reason"],
            revoked_at=row["revoked_at"],
        )
        if row["revoked_by"] is not None
        else None
    )
    claim = (
        ApprovalClaim(claimed_by=row["claimed_by"], claimed_at=row["claimed_at"])
        if row["claimed_by"] is not None
        else None
    )
    facts = ApprovalFacts(
        id=row["id"],
        binding=binding,
        binding_sha256=row["binding_sha256"],
        reason=row["reason"],
        decision=decision,
        revocation=revocation,
        claim=claim,
        checked_at=checked_at,
    )
    if facts.status != row["status"]:
        raise RuntimeError("Derived approval status differs between layers.")
    return facts


def check_binding(state: ApprovalState, expected: str) -> None:
    if expected != state.facts.binding_sha256:
        raise approval_denied(
            409,
            "approval_conflict",
            "The approval changed after it was displayed. Review it again.",
            state.facts.id,
        )


def closed(state: ApprovalState) -> AccessError:
    return approval_denied(
        409,
        "approval_closed",
        f"This approval is {state.status} and cannot change.",
        state.facts.id,
    )


def append_event(
    session: Session,
    principal: Principal,
    state: ApprovalState,
    kind: str,
    reason: str | None,
) -> None:
    insert(
        session,
        """
        INSERT INTO quantumguard.approval_events
            (organization_id, approval_id, kind, binding_sha256, actor_id, reason)
        VALUES (:org, :id, :kind, :binding, :actor, :reason)
        """,
        {
            "org": principal.organization_id,
            "id": state.facts.id,
            "kind": kind,
            "binding": state.facts.binding_sha256,
            "actor": principal.user_id,
            "reason": reason,
        },
        conflict=("approval_closed", "This approval changed and cannot be updated."),
        resource_id=state.facts.id,
    )


def insert(
    session: Session,
    statement: str,
    values: dict[str, Any],
    *,
    conflict: tuple[str, str],
    resource_id: UUID | None = None,
) -> None:
    """Report trigger and uniqueness failures as conflicts and keep other errors fatal."""
    try:
        with session.begin_nested():
            session.execute(text(statement), values)
    except DBAPIError as error:
        if getattr(error.orig, "sqlstate", None) not in {"55000", "23505", "42501"}:
            raise
        raise approval_denied(409, *conflict, resource_id) from None


def open_request(
    session: Session, principal: Principal, plan_id: UUID
) -> RowMapping | None:
    return (
        session.execute(
            text("""
            SELECT request.id FROM quantumguard.approval_requests AS request
            WHERE request.organization_id = :org AND request.plan_id = :plan
              AND request.expires_at > clock_timestamp()
              AND NOT EXISTS (
                  SELECT 1 FROM quantumguard.approval_events AS closed
                  WHERE (closed.organization_id, closed.approval_id) =
                      (request.organization_id, request.id)
                    AND closed.kind IN ('rejected', 'revoked'))
            LIMIT 1
        """),
            {"org": principal.organization_id, "plan": plan_id},
        )
        .mappings()
        .one_or_none()
    )


def scope_unavailable(
    session: Session,
    organization_id: UUID,
    application_id: UUID,
    repository_id: UUID | None,
    snapshot: str,
    *,
    share: bool,
) -> bool:
    if repository_id is None:
        return False
    return (
        session.scalar(
            text(SHARED_SCOPE_SQL if share else SCOPE_SQL),
            {
                "org": organization_id,
                "app": application_id,
                "repo": repository_id,
                "snapshot": snapshot,
            },
        )
        is None
    )


def current_validation(
    session: Session,
    principal: Principal,
    run_id: UUID,
    application_id: UUID,
    policy: ValidationPolicy | None,
) -> str:
    """Fingerprint the evidence a validation would use for this run right now."""
    if policy is None:
        raise approval_denied(
            503,
            "validation_policy_unavailable",
            "The validation policy is unavailable.",
        )
    checkpoint, _ = source_checkpoint(
        session, principal.organization_id, run_id, application_id
    )
    return validation_inputs(session, checkpoint, policy).digest()
