"""Remediation facts and the status derived from them and the linked rescan."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field

from app.contracts import Snapshot
from app.migration_plans.contracts import PlanRecord
from app.scanner_contract import Digest
from app.scans import FailureCode, ScanStatus, UtcTime

RemediationStatus = Literal[
    "claimed",
    "denied",
    "test_failed",
    "rescan_queued",
    "rescan_running",
    "rescan_failed",
    "reassessment_ready",
    "reassessed",
]
DenialCode = Literal[
    "approval_revoked",
    "approval_expired",
    "approval_stale",
    "approval_conflict",
    "lab_unavailable",
    "lab_unsafe",
    "base_changed",
    "template_inapplicable",
]
CoverageReason = Literal[
    "target_partial", "increased_limitations", "detector_changed", "scope_unverified"
]
TemplateId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")]


class RemediationCommand(PlanRecord):
    approval_id: Annotated[UUID, Field(strict=False)]
    binding_sha256: Digest = Field(
        description="Hash of the approval binding the operator examined."
    )


class RemediationTemplateView(PlanRecord):
    id: TemplateId
    version: str
    fixture: str
    test_id: TemplateId


class PatchView(PlanRecord):
    patch_sha256: Digest
    identity_sha256: Digest
    base_snapshot: Snapshot
    result_snapshot: Digest
    changed_paths: tuple[str, ...]
    content: str = Field(
        description="Unified diff of the lab files. Plain text, never executed."
    )
    authorization_id: UUID
    created_at: UtcTime


class CheckView(PlanRecord):
    test_id: TemplateId
    status: Literal["passed", "failed"]
    code: str
    checked_at: UtcTime


class RescanView(PlanRecord):
    scan_id: UUID
    status: ScanStatus
    failure_code: FailureCode | None
    requested_at: UtcTime


class ReassessmentView(PlanRecord):
    from_version_id: UUID
    to_version_id: UUID
    coverage_assessment: Literal["regressed", "unknown"]
    coverage_reasons: tuple[CoverageReason, ...]
    added: int
    modified: int
    not_observed: int
    reassessed_at: UtcTime


class RemediationPermissions(PlanRecord):
    execute: bool
    reassess: bool


class RemediationView(PlanRecord):
    id: UUID
    approval_id: UUID
    binding_sha256: Digest
    plan_id: UUID
    revision: int
    plan_hash: Digest
    application_id: UUID
    repository_id: UUID
    base_snapshot: Snapshot
    requested_by: UUID
    requested_at: UtcTime
    status: RemediationStatus
    denial: DenialCode | None
    denied_at: UtcTime | None
    template: RemediationTemplateView
    patch: PatchView | None
    check: CheckView | None
    rescan: RescanView | None
    reassessment: ReassessmentView | None
    permissions: RemediationPermissions
    external_effect: Literal["none"] = Field(
        "none", description="Lab remediation writes no external system."
    )
    pull_request: Literal["disabled"] = Field(
        "disabled", description="Draft pull requests are not enabled."
    )
    checked_at: UtcTime


class RemediationPage(PlanRecord):
    items: Annotated[tuple[RemediationView, ...], Field(max_length=1)]
