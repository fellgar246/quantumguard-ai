"""Versioned input, outcomes and usage for a structured provider invocation."""

import json
from typing import Annotated, Literal, Protocol, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from app.knowledge.manifest import reject_duplicate_keys
from app.knowledge.retrieval_contract import MAX_TOP_K, Citation
from app.scanner_contract import Digest

DEFAULT_MAX_OUTPUT_TOKENS = 2000
MAX_PROVIDER_REPLY_BYTES = 64 * 1024

ModelID = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
]
DraftText = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)
]
Nonnegative = Annotated[int, Field(ge=0)]
QuotaAmount = Annotated[int, Field(ge=0, le=9223372036854775807)]
type ErrorCode = Literal[
    "timeout",
    "throttled",
    "unavailable",
    "invalid_response",
    "output_limit",
    "quota_exhausted",
    "quota_unavailable",
]


class ProviderRecord(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class ProviderIdentity(ProviderRecord):
    name: Literal["mock", "bedrock"]
    model_id: ModelID


class ProviderRequest(ProviderRecord):
    schema_version: Literal["1.0"] = "1.0"
    request_id: UUID
    objective: Literal["migration_review"]
    evidence: Annotated[tuple[Citation, ...], Field(max_length=MAX_TOP_K)] = ()
    finding_ids: Annotated[tuple[UUID, ...], Field(max_length=32)] = ()
    max_output_tokens: Annotated[int, Field(ge=1, le=DEFAULT_MAX_OUTPUT_TOKENS)] = (
        DEFAULT_MAX_OUTPUT_TOKENS
    )

    @model_validator(mode="after")
    def unique_references(self) -> Self:
        if len({citation.chunk_id for citation in self.evidence}) != len(self.evidence):
            raise ValueError("Each evidence chunk may be supplied once.")
        if len(set(self.finding_ids)) != len(self.finding_ids):
            raise ValueError("Each finding may be supplied once.")
        return self


class InvocationEstimate(ProviderRecord):
    """Locally calculated upper bounds for one invocation."""

    input_tokens: QuotaAmount
    cost_microusd: QuotaAmount


class Recommendation(ProviderRecord):
    summary: DraftText = Field(repr=False)
    citation_ids: Annotated[
        tuple[Digest, ...], Field(min_length=1, max_length=MAX_TOP_K)
    ]
    finding_ids: Annotated[tuple[UUID, ...], Field(max_length=32)] = ()

    @model_validator(mode="after")
    def unique_references(self) -> Self:
        if len(set(self.citation_ids)) != len(self.citation_ids):
            raise ValueError("Each citation may be referenced once per recommendation.")
        if len(set(self.finding_ids)) != len(self.finding_ids):
            raise ValueError("Each finding may be referenced once per recommendation.")
        return self


class ProviderDraft(ProviderRecord):
    summary: DraftText = Field(repr=False)
    recommendations: Annotated[
        tuple[Recommendation, ...], Field(min_length=1, max_length=8)
    ]


class MeteredUsage(ProviderRecord):
    kind: Literal["simulated", "reported"]
    input_tokens: Nonnegative
    output_tokens: Nonnegative
    total_tokens: Nonnegative
    estimated_cost_microusd: Nonnegative | None

    @model_validator(mode="after")
    def consistent_accounting(self) -> Self:
        if self.total_tokens != self.input_tokens + self.output_tokens:
            raise ValueError(
                "The total token count must equal the sum of input and output tokens."
            )
        if self.kind == "simulated" and self.estimated_cost_microusd != 0:
            raise ValueError(
                "The local simulation must have zero estimated cloud cost."
            )
        return self


class UnmeteredUsage(ProviderRecord):
    kind: Literal["unknown", "not_invoked"]


type ProviderUsage = Annotated[
    MeteredUsage | UnmeteredUsage, Field(discriminator="kind")
]


class OutcomeMetadata(ProviderRecord):
    schema_version: Literal["1.0"] = "1.0"
    request_id: UUID
    provider: ProviderIdentity
    usage: ProviderUsage

    @model_validator(mode="after")
    def consistent_provider_mode(self) -> Self:
        if isinstance(self.usage, MeteredUsage):
            expected = "simulated" if self.provider.name == "mock" else "reported"
            if self.usage.kind != expected:
                raise ValueError("The usage mode must match the provider.")
        return self


class ProviderSuccess(OutcomeMetadata):
    status: Literal["success"]
    usage: MeteredUsage
    output: ProviderDraft


class ProviderRefusal(OutcomeMetadata):
    status: Literal["refused"]
    reason: Literal["insufficient_evidence", "policy_refusal"]


class ProviderFailure(OutcomeMetadata):
    status: Literal["error"]
    code: ErrorCode


type ProviderOutcome = Annotated[
    ProviderSuccess | ProviderRefusal | ProviderFailure, Field(discriminator="status")
]

OUTCOME = TypeAdapter[ProviderOutcome](ProviderOutcome)


class Provider(Protocol):
    @property
    def identity(self) -> ProviderIdentity: ...

    def invoke(self, request: ProviderRequest) -> ProviderOutcome: ...


def provider_failure(
    request: ProviderRequest,
    provider: ProviderIdentity,
    code: ErrorCode,
    usage: ProviderUsage,
) -> ProviderFailure:
    return ProviderFailure(
        status="error",
        request_id=request.request_id,
        provider=provider,
        code=code,
        usage=usage,
    )


def validate_outcome(
    request: ProviderRequest, provider: ProviderIdentity, raw: bytes
) -> ProviderOutcome:
    """Validate the trusted adapter envelope and restrict returned references to the request."""
    unknown = UnmeteredUsage(kind="unknown")
    if len(raw) > MAX_PROVIDER_REPLY_BYTES:
        return provider_failure(request, provider, "invalid_response", unknown)
    try:
        document = raw.decode("utf-8")
        payload = json.loads(document, object_pairs_hook=reject_duplicate_keys)
        if not isinstance(payload, dict):
            return provider_failure(request, provider, "invalid_response", unknown)
        metadata = OutcomeMetadata.model_validate_json(
            json.dumps(
                {
                    key: payload[key]
                    for key in OutcomeMetadata.model_fields
                    if key in payload
                }
            )
        )
    except (ValueError, RecursionError):
        return provider_failure(request, provider, "invalid_response", unknown)

    if metadata.request_id != request.request_id or metadata.provider != provider:
        return provider_failure(request, provider, "invalid_response", unknown)
    try:
        outcome = OUTCOME.validate_json(document)
    except ValidationError:
        return provider_failure(request, provider, "invalid_response", metadata.usage)

    if outcome.status == "success":
        if outcome.usage.output_tokens > request.max_output_tokens:
            return provider_failure(request, provider, "output_limit", outcome.usage)
        allowed_citations = {citation.chunk_id for citation in request.evidence}
        allowed_findings = set(request.finding_ids)
        if any(
            not allowed_citations.issuperset(item.citation_ids)
            or not allowed_findings.issuperset(item.finding_ids)
            for item in outcome.output.recommendations
        ):
            return provider_failure(
                request, provider, "invalid_response", outcome.usage
            )
    return outcome


def provider_schema(kind: Literal["request", "outcome"]) -> dict[str, object]:
    schema = (
        ProviderRequest.model_json_schema()
        if kind == "request"
        else OUTCOME.json_schema()
    )
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", **schema}
