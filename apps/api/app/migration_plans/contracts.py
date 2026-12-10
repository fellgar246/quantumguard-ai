"""Immutable migration plan content and its versioned SHA-256 identity."""

import json
from hashlib import sha256
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.agents.contracts import LibraryVersion
from app.contracts import Snapshot
from app.integrations.provider_contract import ProviderIdentity
from app.knowledge.ingest import MAX_PDF_PAGES, canonical_json
from app.knowledge.manifest import ManifestVersion, reject_duplicate_keys
from app.knowledge.retrieval_contract import MAX_TOP_K, Citation, PDFAnchor
from app.risk.catalog import Purpose, Version
from app.scanner_contract import AlgorithmID, Digest, LibraryID
from app.scans import UtcTime

MAX_PLAN_ITEMS = 32
MAX_REVISION = 2_147_483_647


def _unique_ids(values: tuple[str, ...]) -> tuple[str, ...]:
    if len(set(values)) != len(values):
        raise ValueError("References must be unique.")
    return tuple(sorted(values))


def _nonblank(value: str) -> str:
    if not value.strip():
        raise ValueError("Plan text must not be blank.")
    return value


PlanKey = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,47}$")]
PlanText = Annotated[
    str, StringConstraints(min_length=1, max_length=2048), AfterValidator(_nonblank)
]
KeyReferences = Annotated[
    tuple[PlanKey, ...], Field(max_length=MAX_PLAN_ITEMS), AfterValidator(_unique_ids)
]
ActionReferences = Annotated[KeyReferences, Field(min_length=1)]
CitationReferences = Annotated[
    tuple[Digest, ...], Field(max_length=MAX_TOP_K), AfterValidator(_unique_ids)
]
FindingReferences = Annotated[
    tuple[Digest, ...], Field(max_length=MAX_PLAN_ITEMS), AfterValidator(_unique_ids)
]
Notes = Annotated[tuple[PlanText, ...], Field(max_length=MAX_PLAN_ITEMS)]


class PlanRecord(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class PlanTarget(PlanRecord):
    kind: Literal["application", "configuration", "endpoint", "library"]
    id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9@._:/-]{0,127}$")]
    version: LibraryVersion


class PlanAction(PlanRecord):
    id: PlanKey
    instruction: PlanText = Field(repr=False)
    expected_result: PlanText = Field(repr=False)


class CompatibilityCheck(PlanRecord):
    id: PlanKey
    library_id: LibraryID
    library_version: LibraryVersion
    algorithm_id: AlgorithmID
    purpose: Purpose
    citation_ids: CitationReferences = ()


class MigrationStep(PlanRecord):
    id: PlanKey
    objective: PlanText = Field(repr=False)
    proposed_change: PlanText = Field(repr=False)
    impact: PlanText = Field(repr=False)
    target: PlanTarget
    depends_on: KeyReferences = ()
    citation_ids: CitationReferences = ()
    compatibility_check_ids: KeyReferences = ()
    test_ids: ActionReferences
    rollback_ids: ActionReferences


class MigrationPlanContent(PlanRecord):
    schema_version: Literal["1.0"] = "1.0"
    hash_profile: Literal["quantumguard.plan-revision.v1"] = Field(
        default="quantumguard.plan-revision.v1",
        description="Canonicalization profile included in the revision hash.",
    )
    plan_id: UUID
    revision: Annotated[int, Field(ge=1, le=MAX_REVISION)]
    tenant_id: UUID
    application_id: UUID
    repository_id: UUID | None = None
    snapshot_id: Snapshot
    source_run_id: UUID
    assessment_id: UUID | None = None
    finding_ids: FindingReferences = ()
    provider: ProviderIdentity
    corpus_version: Digest = Field(description="Digest of the retrieval corpus.")
    policy_version: Version
    policy_sha256: Digest
    compatibility_matrix_version: ManifestVersion | None = None
    summary: PlanText = Field(repr=False)
    steps: Annotated[
        tuple[MigrationStep, ...], Field(min_length=1, max_length=MAX_PLAN_ITEMS)
    ]
    citations: Annotated[tuple[Citation, ...], Field(max_length=MAX_TOP_K)] = ()
    assumptions: Notes = ()
    unknowns: Notes = ()
    compatibility_checks: Annotated[
        tuple[CompatibilityCheck, ...], Field(max_length=MAX_PLAN_ITEMS)
    ] = ()
    prerequisites: Notes = ()
    test_plan: Annotated[
        tuple[PlanAction, ...], Field(min_length=1, max_length=MAX_PLAN_ITEMS)
    ]
    rollback: Annotated[
        tuple[PlanAction, ...], Field(min_length=1, max_length=MAX_PLAN_ITEMS)
    ]

    @field_validator("citations")
    @classmethod
    def order_citations(cls, citations: tuple[Citation, ...]) -> tuple[Citation, ...]:
        if len({citation.chunk_id for citation in citations}) != len(citations):
            raise ValueError("Each citation chunk can appear once.")
        if any(
            isinstance(citation.location, PDFAnchor)
            and citation.location.page > MAX_PDF_PAGES
            for citation in citations
        ):
            raise ValueError(
                "PDF citations must use a page within the ingestion limit."
            )
        return tuple(sorted(citations, key=lambda citation: citation.chunk_id))

    @field_validator("compatibility_checks")
    @classmethod
    def order_checks(
        cls, checks: tuple[CompatibilityCheck, ...]
    ) -> tuple[CompatibilityCheck, ...]:
        _unique_ids(tuple(check.id for check in checks))
        return tuple(sorted(checks, key=lambda check: check.id))

    @model_validator(mode="after")
    def check_internal_references(self) -> Self:
        if self.finding_ids and self.assessment_id is None:
            raise ValueError("Finding references require an assessment.")
        citation_ids = {citation.chunk_id for citation in self.citations}
        check_ids = {check.id for check in self.compatibility_checks}
        test_ids = set(_unique_ids(tuple(action.id for action in self.test_plan)))
        rollback_ids = set(_unique_ids(tuple(action.id for action in self.rollback)))
        if any(
            not citation_ids.issuperset(check.citation_ids)
            for check in self.compatibility_checks
        ):
            raise ValueError(
                "Compatibility checks must refer to citations in the plan."
            )
        previous_steps: set[str] = set()
        for step in self.steps:
            if step.id in previous_steps or not previous_steps.issuperset(
                step.depends_on
            ):
                raise ValueError(
                    "Step IDs must be unique and dependencies must precede their step."
                )
            if not (
                citation_ids.issuperset(step.citation_ids)
                and check_ids.issuperset(step.compatibility_check_ids)
                and test_ids.issuperset(step.test_ids)
                and rollback_ids.issuperset(step.rollback_ids)
            ):
                raise ValueError("Step references must resolve within the plan.")
            previous_steps.add(step.id)
        return self


class RevisionMetadata(PlanRecord):
    status: Literal["draft", "needs_review", "validation_failed", "validated"] = "draft"
    created_at: UtcTime
    updated_at: UtcTime | None = None
    correlation_id: UUID | None = None


class MigrationPlanRevision(PlanRecord):
    content: MigrationPlanContent
    plan_hash: Digest = Field(
        description="SHA-256 of the canonical UTF-8 JSON bytes of content."
    )
    metadata: RevisionMetadata = Field(
        description="Workflow state and timestamps outside the revision hash."
    )

    @classmethod
    def seal(cls, content: MigrationPlanContent, metadata: RevisionMetadata) -> Self:
        content = MigrationPlanContent.model_validate_json(content.model_dump_json())
        return cls(
            content=content, plan_hash=plan_content_hash(content), metadata=metadata
        )

    @model_validator(mode="after")
    def verify_hash(self) -> Self:
        if self.plan_hash != plan_content_hash(self.content):
            raise ValueError("The plan hash does not match the revision content.")
        return self


def canonical_plan_bytes(content: MigrationPlanContent) -> bytes:
    """Encode the validated v1 content as compact, sorted UTF-8 JSON."""
    return canonical_json(content.model_dump(mode="json")).encode("utf-8")


def plan_content_hash(content: MigrationPlanContent) -> str:
    return "sha256:" + sha256(canonical_plan_bytes(content)).hexdigest()


def parse_plan_revision(raw: bytes | str) -> MigrationPlanRevision:
    """Validate a serialized revision and reject ambiguous JSON property names."""
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    return MigrationPlanRevision.model_validate_json(raw)


def plan_revision_schema() -> dict[str, object]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **MigrationPlanRevision.model_json_schema(),
    }
