"""Versioned signed evidence manifest, detached signature and canonical bytes.

The v1 canonical profile encodes the validated manifest as compact UTF-8 JSON
with lexicographically sorted object keys and explicitly sorted collections.
The canonical UTF-8 byte length is strictly capped at 4,096 bytes so raw
post-quantum signing (for example KMS ML-DSA-65 RAW) never truncates or
substitutes an ordinary digest.
"""

import base64
import binascii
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

from app.contracts import Snapshot
from app.knowledge.ingest import canonical_json
from app.knowledge.manifest import reject_duplicate_keys
from app.risk.catalog import Version
from app.scanner_contract import Digest
from app.scans import UtcTime

MANIFEST_SCHEMA_VERSION: Literal["1.0"] = "1.0"
MANIFEST_PROFILE: Literal["quantumguard.evidence-manifest.v1"] = (
    "quantumguard.evidence-manifest.v1"
)
SIGNATURE_SCHEMA_VERSION: Literal["1.0"] = "1.0"
SIGNATURE_PROFILE: Literal["quantumguard.detached-signature.v1"] = (
    "quantumguard.detached-signature.v1"
)
MAX_MANIFEST_BYTES = 4096
MAX_ARTIFACTS = 32
MAX_RELATED_IDS = 16
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_SIGNATURE_B64_CHARS = 8192

SigningProvider = Literal["mock", "aws_kms"]
SigningMode = Literal["simulated", "real"]
SigningAlgorithm = Literal["MOCK_HMAC_SHA256", "ML_DSA_65"]

EvidenceSubjectKind = Literal[
    "cbom_export",
    "cbom_diff",
    "tls_observation",
    "risk_assessment",
    "migration_plan_revision",
    "approval_record",
    "remediation_reassessment",
]
ArtifactKind = Literal[
    "cbom",
    "cbom_diff",
    "tls_evidence",
    "risk_assessment",
    "migration_plan",
    "approval_binding",
    "remediation_patch",
    "remediation_reassessment",
]
RelatedObjectRole = Literal[
    "approval",
    "assessment",
    "from_cbom_version",
    "migration_plan",
    "remediation",
    "rescan",
    "scan",
    "to_cbom_version",
]

ArtifactId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
KeyId = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9:._/@-]{2,255}$")]
MediaType = Annotated[
    str,
    StringConstraints(
        pattern=r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,127}$"
    ),
]


class ManifestSizeError(ValueError):
    """Raised when canonical manifest bytes exceed MAX_MANIFEST_BYTES."""

    def __init__(self, actual_bytes: int, limit_bytes: int = MAX_MANIFEST_BYTES) -> None:
        self.actual_bytes = actual_bytes
        self.limit_bytes = limit_bytes
        super().__init__(
            f"Canonical manifest is {actual_bytes} UTF-8 bytes, exceeding the "
            f"{limit_bytes}-byte limit."
        )


def _valid_base64_signature(value: str) -> str:
    if not value or len(value) > MAX_SIGNATURE_B64_CHARS:
        raise ValueError("Signature must be a non-empty Base64 string within bounds.")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise ValueError("Signature must be valid standard Base64.") from exc
    if not decoded:
        raise ValueError("Decoded signature bytes must not be empty.")
    if base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Signature must use canonical standard Base64 encoding.")
    return value


Base64Signature = Annotated[str, AfterValidator(_valid_base64_signature)]


def _check_provider_mode_algorithm(
    provider: SigningProvider, mode: SigningMode, algorithm: SigningAlgorithm
) -> None:
    if provider == "mock":
        if mode != "simulated" or algorithm != "MOCK_HMAC_SHA256":
            raise ValueError(
                "Mock provider must use simulated mode and MOCK_HMAC_SHA256."
            )
        return
    if provider == "aws_kms":
        if mode != "real" or algorithm != "ML_DSA_65":
            raise ValueError("AWS KMS provider must use real mode and ML_DSA_65.")
        return


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class RelatedObjectRef(EvidenceRecord):
    role: RelatedObjectRole
    object_id: UUID


class ExportedObjectRef(EvidenceRecord):
    kind: EvidenceSubjectKind
    object_id: UUID
    related_ids: Annotated[
        tuple[RelatedObjectRef, ...], Field(max_length=MAX_RELATED_IDS)
    ] = ()

    @field_validator("related_ids")
    @classmethod
    def order_related_ids(
        cls, items: tuple[RelatedObjectRef, ...]
    ) -> tuple[RelatedObjectRef, ...]:
        keys = [(item.role, str(item.object_id)) for item in items]
        if len(set(keys)) != len(keys):
            raise ValueError("Related object references must be unique.")
        return tuple(
            sorted(items, key=lambda item: (item.role, str(item.object_id)))
        )


class EvidenceProvenance(EvidenceRecord):
    scanner_version: Version | None = None
    rule_catalog_version: Version | None = None
    cbom_schema_version: Literal["1.7"] | None = None
    policy_version: Version | None = None
    policy_sha256: Digest | None = None

    @model_validator(mode="after")
    def check_policy_pair(self) -> Self:
        if (self.policy_version is None) != (self.policy_sha256 is None):
            raise ValueError(
                "policy_version and policy_sha256 must be provided together or omitted together."
            )
        return self


class ManifestSigner(EvidenceRecord):
    key_id: KeyId
    provider: SigningProvider
    mode: SigningMode
    algorithm: SigningAlgorithm

    @model_validator(mode="after")
    def check_coupling(self) -> Self:
        _check_provider_mode_algorithm(self.provider, self.mode, self.algorithm)
        return self


class ArtifactDescriptor(EvidenceRecord):
    id: ArtifactId
    kind: ArtifactKind
    media_type: MediaType
    size_bytes: Annotated[int, Field(ge=0, le=MAX_ARTIFACT_BYTES)]
    sha256: Digest


class EvidenceManifest(EvidenceRecord):
    schema_version: Literal["1.0"] = MANIFEST_SCHEMA_VERSION
    canonical_profile: Literal["quantumguard.evidence-manifest.v1"] = Field(
        default=MANIFEST_PROFILE,
        description="Canonicalization profile covered by the detached signature.",
    )
    manifest_id: UUID
    tenant_id: UUID
    application_id: UUID
    repository_id: UUID | None = None
    snapshot_id: Snapshot
    source_run_id: UUID | None = None
    subject: ExportedObjectRef
    created_at: UtcTime
    provenance: EvidenceProvenance = Field(default_factory=EvidenceProvenance)
    signer: ManifestSigner
    artifacts: Annotated[
        tuple[ArtifactDescriptor, ...],
        Field(min_length=1, max_length=MAX_ARTIFACTS),
    ]

    @field_validator("artifacts")
    @classmethod
    def order_artifacts(
        cls, artifacts: tuple[ArtifactDescriptor, ...]
    ) -> tuple[ArtifactDescriptor, ...]:
        ids = [artifact.id for artifact in artifacts]
        if len(set(ids)) != len(ids):
            raise ValueError("Artifact identifiers must be unique within a manifest.")
        return tuple(sorted(artifacts, key=lambda artifact: artifact.id))


class DetachedSignature(EvidenceRecord):
    schema_version: Literal["1.0"] = SIGNATURE_SCHEMA_VERSION
    signature_profile: Literal["quantumguard.detached-signature.v1"] = Field(
        default=SIGNATURE_PROFILE,
        description="Detached signature envelope bound to canonical manifest bytes.",
    )
    manifest_id: UUID
    manifest_sha256: Digest
    manifest_bytes_length: Annotated[int, Field(ge=1, le=MAX_MANIFEST_BYTES)]
    key_id: KeyId
    provider: SigningProvider
    mode: SigningMode
    algorithm: SigningAlgorithm
    signed_at: UtcTime
    signature_b64: Base64Signature

    @model_validator(mode="after")
    def check_coupling(self) -> Self:
        _check_provider_mode_algorithm(self.provider, self.mode, self.algorithm)
        return self

    def signature_bytes(self) -> bytes:
        return base64.b64decode(self.signature_b64.encode("ascii"), validate=True)


def artifact_digest(data: bytes) -> str:
    return "sha256:" + sha256(data).hexdigest()


def describe_artifact(
    *,
    artifact_id: str,
    kind: ArtifactKind,
    media_type: str,
    data: bytes,
) -> ArtifactDescriptor:
    return ArtifactDescriptor(
        id=artifact_id,
        kind=kind,
        media_type=media_type,
        size_bytes=len(data),
        sha256=artifact_digest(data),
    )


def canonical_manifest_bytes(manifest: EvidenceManifest) -> bytes:
    """Encode the validated v1 manifest as compact, sorted UTF-8 JSON within 4,096 bytes."""
    encoded = canonical_json(manifest.model_dump(mode="json")).encode("utf-8")
    if len(encoded) > MAX_MANIFEST_BYTES:
        raise ManifestSizeError(len(encoded), MAX_MANIFEST_BYTES)
    return encoded


def manifest_digest(manifest: EvidenceManifest) -> str:
    return "sha256:" + sha256(canonical_manifest_bytes(manifest)).hexdigest()


def parse_manifest(raw: bytes | str) -> EvidenceManifest:
    """Validate a serialized manifest and reject ambiguous JSON property names."""
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    return EvidenceManifest.model_validate_json(raw)


def parse_detached_signature(raw: bytes | str) -> DetachedSignature:
    """Validate a serialized detached signature and reject duplicate JSON keys."""
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    return DetachedSignature.model_validate_json(raw)


def manifest_schema() -> dict[str, object]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **EvidenceManifest.model_json_schema(),
    }


def signature_schema() -> dict[str, object]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **DetachedSignature.model_json_schema(),
    }
