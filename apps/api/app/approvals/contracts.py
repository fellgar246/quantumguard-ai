"""Approval bindings, immutable decision facts and the lifecycle derived from them.

An approval request binds one exact plan revision to the evidence it was validated
against. Decisions, revocations and execution claims are append-only facts. Status,
expiry and staleness are derived when the facts are read, never stored.
"""

import json
import re
from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from app.contracts import Snapshot
from app.knowledge.ingest import canonical_json
from app.knowledge.manifest import reject_duplicate_keys
from app.migration_plans.contracts import (
    MAX_PLAN_ITEMS,
    MAX_REVISION,
    MigrationPlanContent,
    PlanRecord,
    PlanTarget,
)
from app.risk.catalog import Version
from app.scanner_contract import Digest
from app.scans import UtcTime

BindingProfile = Literal["quantumguard.approval-binding.v1"]
BINDING_PROFILE: BindingProfile = "quantumguard.approval-binding.v1"
DEFAULT_TTL_HOURS = 24
MIN_TTL_HOURS = 1
MAX_TTL_HOURS = 72
MAX_REASON_LENGTH = 1000

ApprovalStatus = Literal["pending", "approved", "rejected", "expired", "revoked"]
DecisionOutcome = Literal["approved", "rejected"]
StaleReason = Literal[
    "revision_superseded",
    "validation_outdated",
    "policy_unavailable",
    "scope_unavailable",
]
DecisionDenial = Literal[
    "role_denied", "self_review_denied", "approval_closed", "approval_stale"
]
OPEN_STATUSES: frozenset[ApprovalStatus] = frozenset({"pending", "approved"})
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _plain_reason(value: str) -> str:
    if _CONTROL.search(value):
        raise ValueError("The reason must not contain control characters.")
    return value


Reason = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_REASON_LENGTH),
    AfterValidator(_plain_reason),
]
TtlHours = Annotated[int, Field(ge=MIN_TTL_HOURS, le=MAX_TTL_HOURS)]
RevisionNumber = Annotated[int, Field(ge=1, le=MAX_REVISION)]


class ApprovalBinding(PlanRecord):
    """The exact facts a reviewer approves. Any change requires a new request."""

    profile: BindingProfile = BINDING_PROFILE
    tenant_id: UUID
    plan_id: UUID
    revision: RevisionNumber
    plan_hash: Digest
    source_run_id: UUID
    application_id: UUID
    repository_id: UUID | None
    snapshot_id: Snapshot = Field(description="Base snapshot the plan was derived from.")
    targets: Annotated[
        tuple[PlanTarget, ...],
        Field(min_length=1, max_length=MAX_PLAN_ITEMS),
    ] = Field(description="Distinct step targets that bound the approved scope.")
    validation_sha256: Digest = Field(
        description="Input fingerprint of the validated receipt the request relies on."
    )
    policy_version: Version
    policy_sha256: Digest
    requested_by: UUID
    requested_at: UtcTime
    expires_at: UtcTime

    @model_validator(mode="after")
    def check_window(self) -> Self:
        hours = (self.expires_at - self.requested_at).total_seconds() / 3600
        if not MIN_TTL_HOURS <= hours <= MAX_TTL_HOURS:
            raise ValueError("The approval window is outside the allowed range.")
        keys = [target.model_dump_json() for target in self.targets]
        if keys != sorted(set(keys)):
            raise ValueError("Targets must be distinct and canonically ordered.")
        return self

    @classmethod
    def for_plan(
        cls,
        plan: MigrationPlanContent,
        plan_hash: str,
        *,
        validation_sha256: str,
        requested_by: UUID,
        requested_at: datetime,
        expires_at: datetime,
    ) -> Self:
        targets = {step.target.model_dump_json(): step.target for step in plan.steps}
        return cls(
            tenant_id=plan.tenant_id,
            plan_id=plan.plan_id,
            revision=plan.revision,
            plan_hash=plan_hash,
            source_run_id=plan.source_run_id,
            application_id=plan.application_id,
            repository_id=plan.repository_id,
            snapshot_id=plan.snapshot_id,
            targets=tuple(targets[key] for key in sorted(targets)),
            validation_sha256=validation_sha256,
            policy_version=plan.policy_version,
            policy_sha256=plan.policy_sha256,
            requested_by=requested_by,
            requested_at=requested_at,
            expires_at=expires_at,
        )


def canonical_binding_bytes(binding: ApprovalBinding) -> bytes:
    return canonical_json(binding.model_dump(mode="json")).encode("utf-8")


def binding_hash(binding: ApprovalBinding) -> str:
    return "sha256:" + sha256(canonical_binding_bytes(binding)).hexdigest()


def parse_binding(raw: bytes) -> ApprovalBinding:
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    binding = ApprovalBinding.model_validate_json(raw)
    if canonical_binding_bytes(binding) != raw:
        raise ValueError("The stored binding is not in canonical form.")
    return binding


class ApprovalDecision(PlanRecord):
    outcome: DecisionOutcome
    reviewer_id: UUID
    reason: Reason
    decided_at: UtcTime


class ApprovalRevocation(PlanRecord):
    revoked_by: UUID
    reason: Reason
    revoked_at: UtcTime


class ApprovalClaim(PlanRecord):
    claimed_by: UUID
    claimed_at: UtcTime


class ApprovalFacts(PlanRecord):
    """Every recorded fact about one request, read at a single database instant."""

    id: UUID
    binding: ApprovalBinding
    binding_sha256: Digest
    reason: Reason
    decision: ApprovalDecision | None
    revocation: ApprovalRevocation | None
    claim: ApprovalClaim | None
    checked_at: UtcTime

    @property
    def status(self) -> ApprovalStatus:
        return derive_status(self)


def derive_status(facts: ApprovalFacts) -> ApprovalStatus:
    """Apply the lifecycle precedence: revocation, rejection, expiry, then decision."""
    if facts.revocation is not None:
        return "revoked"
    if facts.decision is not None and facts.decision.outcome == "rejected":
        return "rejected"
    if facts.checked_at >= facts.binding.expires_at:
        return "expired"
    if facts.decision is not None:
        return "approved"
    return "pending"


def binding_schema() -> dict[str, object]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **ApprovalBinding.model_json_schema(),
    }
