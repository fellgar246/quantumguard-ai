"""Checkpoint and read-only tool contracts for migration review."""

from datetime import timedelta
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    model_validator,
)

from app.assets import Criticality
from app.contracts import Snapshot
from app.integrations.provider_contract import (
    DEFAULT_MAX_OUTPUT_TOKENS,
    ProviderDraft,
    ProviderIdentity,
    ProviderUsage,
)
from app.knowledge.retrieval_contract import MAX_TOP_K, Citation, RetrievalQuery
from app.risk.catalog import Purpose, Version
from app.scanner_contract import AlgorithmID, AssetType, Digest, LibraryID
from app.scans import PublishedScanStatus, UtcTime

MAX_ITERATIONS = 5
MAX_SCHEMA_REPAIRS = 2
MAX_TOOL_CALLS = 12
MAX_REFERENCES = 20
MAX_RUN_DURATION = timedelta(seconds=120)

type ToolName = Literal[
    "get_application_context",
    "get_crypto_inventory",
    "get_risk_findings",
    "get_tls_scan_results",
    "search_security_documents",
    "check_library_compatibility",
]
type MissingReason = Literal[
    "missing_evidence",
    "evidence_expired",
    "compatibility_unknown",
    "upstream_unavailable",
]
type AbstentionReason = (
    MissingReason
    | Literal[
        "access_denied",
        "tool_denied",
        "invalid_evidence",
        "read_in_progress",
        "interrupted_read",
        "deadline_exceeded",
        "tool_limit_exceeded",
        "iteration_limit_exceeded",
        "repair_limit_exceeded",
        "provider_interrupted",
        "provider_refused",
        "provider_unavailable",
        "quota_exhausted",
        "quota_unavailable",
    ]
)
type ResourceKind = Literal["scan", "assessment", "tls_scan"]

ReferenceLimit = Annotated[int, Field(ge=1, le=MAX_REFERENCES)]
LibraryVersion = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,79}$")
]


class AgentRecord(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class ApplicationScope(AgentRecord):
    organization_id: UUID
    application_id: UUID


class ResourceScope(AgentRecord):
    application: ApplicationScope
    kind: ResourceKind
    resource_id: UUID


class ApplicationCall(AgentRecord):
    name: Literal["get_application_context"]


class InventoryCall(AgentRecord):
    name: Literal["get_crypto_inventory"]
    scan_id: UUID
    asset_type: AssetType | None = None
    limit: ReferenceLimit = 10


class FindingsCall(AgentRecord):
    name: Literal["get_risk_findings"]
    assessment_id: UUID
    limit: ReferenceLimit = 10


class TLSCall(AgentRecord):
    name: Literal["get_tls_scan_results"]
    tls_scan_id: UUID


class SearchCall(RetrievalQuery):
    name: Literal["search_security_documents"]


class CompatibilityCall(AgentRecord):
    name: Literal["check_library_compatibility"]
    library_id: LibraryID
    library_version: LibraryVersion
    algorithm_id: AlgorithmID
    purpose: Purpose


type ToolCall = Annotated[
    ApplicationCall
    | InventoryCall
    | FindingsCall
    | TLSCall
    | SearchCall
    | CompatibilityCall,
    Field(discriminator="name"),
]


class ApplicationEvidence(ApplicationCall):
    criticality: Criticality


class InventoryEvidence(AgentRecord):
    name: Literal["get_crypto_inventory"]
    scan_id: UUID
    snapshot: Snapshot
    coverage: PublishedScanStatus
    asset_type: AssetType | None = None
    asset_ids: Annotated[
        tuple[Digest, ...], Field(min_length=1, max_length=MAX_REFERENCES)
    ]
    has_more: bool

    @model_validator(mode="after")
    def unique_assets(self) -> Self:
        if len(set(self.asset_ids)) != len(self.asset_ids):
            raise ValueError("Inventory references must be unique.")
        return self


class FindingsEvidence(AgentRecord):
    name: Literal["get_risk_findings"]
    assessment_id: UUID
    finding_ids: Annotated[tuple[Digest, ...], Field(max_length=MAX_REFERENCES)]
    has_more: bool

    @model_validator(mode="after")
    def valid_findings_page(self) -> Self:
        if len(set(self.finding_ids)) != len(self.finding_ids) or (
            self.has_more and not self.finding_ids
        ):
            raise ValueError(
                "The findings page must contain unique references and make progress."
            )
        return self


class TLSEvidenceReference(TLSCall):
    attempt_id: UUID


class SearchEvidence(AgentRecord):
    name: Literal["search_security_documents"]
    index_id: UUID
    corpus_sha256: Digest
    citations: Annotated[
        tuple[Citation, ...], Field(min_length=1, max_length=MAX_TOP_K)
    ]

    @model_validator(mode="after")
    def unique_citations(self) -> Self:
        if len({citation.chunk_id for citation in self.citations}) != len(
            self.citations
        ):
            raise ValueError("Document citations must be unique.")
        return self


class CompatibilityEvidence(CompatibilityCall):
    matrix_version: Version
    disposition: Literal["supported", "unsupported"]
    citation_id: Digest


type Evidence = Annotated[
    ApplicationEvidence
    | InventoryEvidence
    | FindingsEvidence
    | TLSEvidenceReference
    | SearchEvidence
    | CompatibilityEvidence,
    Field(discriminator="name"),
]


class AvailableRead(AgentRecord):
    status: Literal["available"]
    scope: ApplicationScope
    evidence: Evidence


class UnavailableRead(AgentRecord):
    status: Literal["unavailable"]
    scope: ApplicationScope
    reason: MissingReason


type ToolResult = Annotated[
    AvailableRead | UnavailableRead, Field(discriminator="status")
]


class RunLimits(AgentRecord):
    iterations: Annotated[int, Field(ge=1, le=MAX_ITERATIONS)] = MAX_ITERATIONS
    schema_repairs: Annotated[int, Field(ge=0, le=MAX_SCHEMA_REPAIRS)] = (
        MAX_SCHEMA_REPAIRS
    )
    tool_calls: Annotated[int, Field(ge=1, le=MAX_TOOL_CALLS)] = MAX_TOOL_CALLS
    output_tokens: Annotated[int, Field(ge=1, le=DEFAULT_MAX_OUTPUT_TOKENS)] = (
        DEFAULT_MAX_OUTPUT_TOKENS
    )


class RunCounters(AgentRecord):
    iterations: Annotated[int, Field(ge=0, le=MAX_ITERATIONS)] = 0
    schema_repairs: Annotated[int, Field(ge=0, le=MAX_SCHEMA_REPAIRS)] = 0
    tool_calls: Annotated[int, Field(ge=0, le=MAX_TOOL_CALLS)] = 0


class InvocationAccounting(AgentRecord):
    request_id: UUID
    usage: ProviderUsage


class PendingRead(AgentRecord):
    name: ToolName
    ordinal: Annotated[int, Field(ge=1, le=MAX_TOOL_CALLS)]
    resource_id: UUID | None = None


class RunState(AgentRecord):
    schema_version: Literal["1.0"] = "1.0"
    graph_version: Literal["1.0.0"] = "1.0.0"
    run_id: UUID
    scope: ApplicationScope
    actor_id: UUID
    provider: ProviderIdentity
    started_at: UtcTime
    deadline: UtcTime
    required_tools: Annotated[tuple[ToolName, ...], Field(min_length=1, max_length=6)]
    read_plan_sha256: Digest | None = None
    limits: RunLimits = RunLimits()
    counters: RunCounters = RunCounters()
    state: Literal["collecting", "ready_for_draft", "draft_ready", "abstained"] = (
        "collecting"
    )
    pending: PendingRead | None = None
    pending_invocation: UUID | None = None
    evidence: Annotated[tuple[Evidence, ...], Field(max_length=MAX_TOOL_CALLS)] = ()
    usage: Annotated[
        tuple[InvocationAccounting, ...], Field(max_length=MAX_ITERATIONS)
    ] = ()
    abstention_reason: AbstentionReason | None = None
    draft: ProviderDraft | None = None

    @model_validator(mode="after")
    def checkpoint_consistency(self) -> Self:
        if not timedelta() < self.deadline - self.started_at <= MAX_RUN_DURATION:
            raise ValueError(
                "The deadline must follow the start within the run duration limit."
            )
        if len(set(self.required_tools)) != len(self.required_tools):
            raise ValueError("Required tools must be unique.")
        if (
            self.counters.iterations > self.limits.iterations
            or self.counters.schema_repairs
            > min(self.limits.schema_repairs, self.counters.iterations)
            or self.counters.tool_calls > self.limits.tool_calls
            or len(self.usage) > self.counters.iterations
            or len(self.evidence) + int(self.pending is not None)
            > self.counters.tool_calls
        ):
            raise ValueError(
                "Checkpoint counters must agree with their execution limits."
            )
        if len({entry.request_id for entry in self.usage}) != len(self.usage):
            raise ValueError("Invocation usage must be recorded once.")
        if self.pending is not None and (
            self.state != "collecting"
            or self.pending.ordinal != self.counters.tool_calls
        ):
            raise ValueError("Only the current read can be pending.")
        if (self.state == "abstained") != (self.abstention_reason is not None):
            raise ValueError("Abstention requires a terminal reason.")
        if (
            self.state in ("ready_for_draft", "draft_ready")
            and not self.has_required_evidence()
        ):
            raise ValueError("A draft requires evidence from the required tools.")
        if self.pending_invocation is not None and (
            self.read_plan_sha256 is None
            or self.state != "ready_for_draft"
            or self.counters.iterations <= len(self.usage)
            or any(entry.request_id == self.pending_invocation for entry in self.usage)
        ):
            raise ValueError(
                "A provider claim requires an unused iteration on a ready workflow."
            )
        if (self.state == "draft_ready") != (self.draft is not None) or (
            self.draft is not None and (self.read_plan_sha256 is None or not self.usage)
        ):
            raise ValueError(
                "A completed draft requires an accounted workflow invocation."
            )
        return self

    def has_required_evidence(self) -> bool:
        return set(self.required_tools).issubset(item.name for item in self.evidence)


TOOL_CALL = TypeAdapter[ToolCall](ToolCall)
TOOL_RESULT = TypeAdapter[ToolResult](ToolResult)


def agent_schema(
    kind: Literal["state", "tool-call", "tool-result"],
) -> dict[str, object]:
    if kind == "state":
        schema = RunState.model_json_schema()
    else:
        schema = (TOOL_CALL if kind == "tool-call" else TOOL_RESULT).json_schema()
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", **schema}
