"""Offline simulated signer and strict fail-closed evidence verifier.

The local simulated signer uses standard-library HMAC-SHA256 with a public,
non-secret domain-separated label derived from the key_id. Because no secret
key material exists in the mock path, simulated signatures are always marked
``mode="simulated"`` and verify at most as ``verified_simulated`` — never as
``verified_pqc``.
"""

import base64
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from typing import Literal, Protocol
from uuid import UUID

from pydantic import ValidationError

from app.evidence.contracts import (
    DetachedSignature,
    EvidenceManifest,
    EvidenceRecord,
    EvidenceSubjectKind,
    ManifestSizeError,
    SigningAlgorithm,
    SigningMode,
    SigningProvider,
    artifact_digest,
    canonical_manifest_bytes,
    parse_detached_signature,
    parse_manifest,
)
from app.evidence.trust import KeyStatus, KeyTrustError, TrustedKey, TrustedKeyRegistry
from app.knowledge.manifest import ManifestError

MOCK_SIGNER_DOMAIN = b"quantumguard.mock-signer.v1:"

VerificationStatus = Literal[
    "verified_simulated",
    "verified_pqc",
    "invalid",
    "untrusted_key",
    "simulated_rejected",
    "oversize_manifest",
    "provider_unavailable",
]

VerificationReason = Literal[
    "ok_simulated",
    "ok_pqc",
    "invalid_manifest_json",
    "duplicate_manifest_keys",
    "manifest_schema_invalid",
    "manifest_oversize",
    "invalid_signature_json",
    "duplicate_signature_keys",
    "signature_schema_invalid",
    "manifest_id_mismatch",
    "manifest_record_mismatch",
    "manifest_sha256_mismatch",
    "manifest_length_mismatch",
    "signer_binding_mismatch",
    "key_unknown",
    "key_untrusted_scope",
    "key_revoked",
    "key_algorithm_mismatch",
    "key_provider_mismatch",
    "key_mode_mismatch",
    "simulated_not_allowed",
    "artifact_missing",
    "artifact_size_mismatch",
    "artifact_hash_mismatch",
    "signature_invalid",
    "real_verifier_unavailable",
]

ArtifactFailureReason = Literal[
    "artifact_missing",
    "artifact_size_mismatch",
    "artifact_hash_mismatch",
]
ArtifactCheckReason = Literal["matched"] | ArtifactFailureReason


class ArtifactCheckResult(EvidenceRecord):
    id: str
    expected_size_bytes: int
    actual_size_bytes: int | None
    expected_sha256: str
    actual_sha256: str | None
    matched: bool
    reason: ArtifactCheckReason


class VerificationResult(EvidenceRecord):
    status: VerificationStatus
    verified: bool
    verified_pqc: bool
    mode: SigningMode | None = None
    provider: SigningProvider | None = None
    algorithm: SigningAlgorithm | None = None
    key_id: str | None = None
    key_status: KeyStatus | None = None
    manifest_id: UUID | None = None
    manifest_sha256: str | None = None
    manifest_bytes_length: int | None = None
    reason: VerificationReason
    detail: str
    artifact_checks: tuple[ArtifactCheckResult, ...] = ()


class SignatureVerifier(Protocol):
    """Cryptographic signature check for a resolved trusted key."""

    def verify_bytes(
        self, key: TrustedKey, canonical_bytes: bytes, signature_bytes: bytes
    ) -> bool: ...


@dataclass(frozen=True)
class EvidenceBinding:
    """Authoritative scope and source of a stored manifest."""

    tenant_id: UUID
    manifest_id: UUID
    application_id: UUID
    repository_id: UUID | None
    snapshot_id: str
    source_run_id: UUID | None
    subject_kind: EvidenceSubjectKind
    subject_object_id: UUID

    def matches(self, manifest: EvidenceManifest) -> bool:
        return self == EvidenceBinding(
            tenant_id=manifest.tenant_id,
            manifest_id=manifest.manifest_id,
            application_id=manifest.application_id,
            repository_id=manifest.repository_id,
            snapshot_id=manifest.snapshot_id,
            source_run_id=manifest.source_run_id,
            subject_kind=manifest.subject.kind,
            subject_object_id=manifest.subject.object_id,
        )


def _mock_tag(key_id: str, canonical_bytes: bytes) -> bytes:
    """Compute the deterministic, non-secret local mock HMAC-SHA256 tag."""
    label = MOCK_SIGNER_DOMAIN + key_id.encode("utf-8")
    return hmac.new(label, canonical_bytes, sha256).digest()


class MockEvidenceSigner:
    """Offline simulated signer and verifier. Never produces real PQ claims."""

    def sign(
        self,
        manifest: EvidenceManifest,
        registry: TrustedKeyRegistry,
        *,
        signed_at: datetime | None = None,
    ) -> DetachedSignature:
        key = registry.resolve_for_signing(manifest.signer.key_id, manifest.tenant_id)
        if key.provider != "mock" or key.mode != "simulated":
            raise KeyTrustError(
                "key_provider_mismatch",
                "MockEvidenceSigner can only sign with trusted mock keys.",
            )
        if (
            manifest.signer.provider != key.provider
            or manifest.signer.mode != key.mode
            or manifest.signer.algorithm != key.algorithm
        ):
            raise KeyTrustError(
                "signer_binding_mismatch",
                "Manifest signer fields do not match the trusted mock key.",
            )
        encoded = canonical_manifest_bytes(manifest)
        tag = _mock_tag(key.key_id, encoded)
        timestamp = (
            datetime.now(UTC) if signed_at is None else signed_at.astimezone(UTC)
        )
        return DetachedSignature(
            manifest_id=manifest.manifest_id,
            manifest_sha256="sha256:" + sha256(encoded).hexdigest(),
            manifest_bytes_length=len(encoded),
            key_id=key.key_id,
            provider=key.provider,
            mode=key.mode,
            algorithm=key.algorithm,
            signed_at=timestamp,
            signature_b64=base64.b64encode(tag).decode("ascii"),
        )

    def verify_bytes(
        self, key: TrustedKey, canonical_bytes: bytes, signature_bytes: bytes
    ) -> bool:
        if key.provider != "mock" or key.mode != "simulated":
            return False
        expected = _mock_tag(key.key_id, canonical_bytes)
        return hmac.compare_digest(expected, signature_bytes)


def _failed(
    *,
    status: VerificationStatus,
    reason: VerificationReason,
    detail: str,
    manifest: EvidenceManifest | None = None,
    key: TrustedKey | None = None,
    manifest_sha256: str | None = None,
    manifest_bytes_length: int | None = None,
    artifact_checks: tuple[ArtifactCheckResult, ...] = (),
) -> VerificationResult:
    return VerificationResult(
        status=status,
        verified=False,
        verified_pqc=False,
        mode=manifest.signer.mode if manifest is not None else None,
        provider=manifest.signer.provider if manifest is not None else None,
        algorithm=manifest.signer.algorithm if manifest is not None else None,
        key_id=manifest.signer.key_id if manifest is not None else None,
        key_status=key.status if key is not None else None,
        manifest_id=manifest.manifest_id if manifest is not None else None,
        manifest_sha256=manifest_sha256,
        manifest_bytes_length=manifest_bytes_length,
        reason=reason,
        detail=detail,
        artifact_checks=artifact_checks,
    )


def verify_signed_evidence(
    *,
    manifest_raw: bytes | str,
    signature_raw: bytes | str,
    artifacts: Mapping[str, bytes],
    registry: TrustedKeyRegistry,
    require_real: bool = False,
    mock_verifier: SignatureVerifier | None = None,
    real_verifier: SignatureVerifier | None = None,
    expected_binding: EvidenceBinding | None = None,
) -> VerificationResult:
    """Strictly verify a signed evidence manifest, detached signature and artifacts.

    Every failure mode fails closed. Simulated signatures can never produce
    ``verified_pqc`` and are rejected whenever ``require_real=True``.
    """
    try:
        manifest = parse_manifest(manifest_raw)
    except ManifestError:
        return _failed(
            status="invalid",
            reason="duplicate_manifest_keys",
            detail="Manifest JSON contains duplicate property names.",
        )
    except json.JSONDecodeError:
        return _failed(
            status="invalid",
            reason="invalid_manifest_json",
            detail="Manifest is not valid JSON.",
        )
    except ValidationError:
        return _failed(
            status="invalid",
            reason="manifest_schema_invalid",
            detail="Manifest failed strict v1 schema validation.",
        )

    if expected_binding is not None and not expected_binding.matches(manifest):
        return _failed(
            status="invalid",
            reason="manifest_record_mismatch",
            detail="Manifest does not match the stored evidence record.",
        )

    try:
        canonical_bytes = canonical_manifest_bytes(manifest)
    except ManifestSizeError as error:
        return _failed(
            status="oversize_manifest",
            reason="manifest_oversize",
            detail=str(error),
            manifest=manifest,
            manifest_bytes_length=error.actual_bytes,
        )

    computed_sha256 = "sha256:" + sha256(canonical_bytes).hexdigest()
    bytes_length = len(canonical_bytes)

    try:
        signature = parse_detached_signature(signature_raw)
    except ManifestError:
        return _failed(
            status="invalid",
            reason="duplicate_signature_keys",
            detail="Detached signature JSON contains duplicate property names.",
            manifest=manifest,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )
    except json.JSONDecodeError:
        return _failed(
            status="invalid",
            reason="invalid_signature_json",
            detail="Detached signature is not valid JSON.",
            manifest=manifest,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )
    except ValidationError:
        return _failed(
            status="invalid",
            reason="signature_schema_invalid",
            detail="Detached signature failed strict v1 schema validation.",
            manifest=manifest,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )

    if signature.manifest_id != manifest.manifest_id:
        return _failed(
            status="invalid",
            reason="manifest_id_mismatch",
            detail="Detached signature manifest_id does not match the manifest.",
            manifest=manifest,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )
    if signature.manifest_bytes_length != bytes_length:
        return _failed(
            status="invalid",
            reason="manifest_length_mismatch",
            detail="Detached signature manifest_bytes_length does not match canonical bytes.",
            manifest=manifest,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )
    if signature.manifest_sha256 != computed_sha256:
        return _failed(
            status="invalid",
            reason="manifest_sha256_mismatch",
            detail="Detached signature manifest_sha256 does not match canonical bytes.",
            manifest=manifest,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )
    if (
        signature.key_id != manifest.signer.key_id
        or signature.provider != manifest.signer.provider
        or signature.mode != manifest.signer.mode
        or signature.algorithm != manifest.signer.algorithm
    ):
        return _failed(
            status="invalid",
            reason="signer_binding_mismatch",
            detail="Detached signature identity does not match manifest.signer.",
            manifest=manifest,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )

    try:
        trusted_key = registry.resolve_for_verification(
            manifest.signer.key_id, manifest.tenant_id
        )
    except KeyTrustError as error:
        reason_map: dict[str, VerificationReason] = {
            "key_unknown": "key_unknown",
            "key_untrusted_scope": "key_untrusted_scope",
            "key_revoked": "key_revoked",
        }
        return _failed(
            status="untrusted_key",
            reason=reason_map.get(error.code, "key_unknown"),
            detail=str(error),
            manifest=manifest,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )

    if trusted_key.provider != manifest.signer.provider:
        return _failed(
            status="untrusted_key",
            reason="key_provider_mismatch",
            detail="Trusted key provider does not match manifest signer provider.",
            manifest=manifest,
            key=trusted_key,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )
    if trusted_key.mode != manifest.signer.mode:
        return _failed(
            status="untrusted_key",
            reason="key_mode_mismatch",
            detail="Trusted key mode does not match manifest signer mode.",
            manifest=manifest,
            key=trusted_key,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )
    if trusted_key.algorithm != manifest.signer.algorithm:
        return _failed(
            status="untrusted_key",
            reason="key_algorithm_mismatch",
            detail="Trusted key algorithm does not match manifest signer algorithm.",
            manifest=manifest,
            key=trusted_key,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )

    if require_real and trusted_key.mode == "simulated":
        return _failed(
            status="simulated_rejected",
            reason="simulated_not_allowed",
            detail="Simulated signatures are rejected when real verification is required.",
            manifest=manifest,
            key=trusted_key,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
        )

    checks: list[ArtifactCheckResult] = []
    first_artifact_failure: ArtifactFailureReason | None = None
    for descriptor in manifest.artifacts:
        payload = artifacts.get(descriptor.id)
        if payload is None:
            checks.append(
                ArtifactCheckResult(
                    id=descriptor.id,
                    expected_size_bytes=descriptor.size_bytes,
                    actual_size_bytes=None,
                    expected_sha256=descriptor.sha256,
                    actual_sha256=None,
                    matched=False,
                    reason="artifact_missing",
                )
            )
            if first_artifact_failure is None:
                first_artifact_failure = "artifact_missing"
            continue
        actual_size = len(payload)
        actual_sha256 = artifact_digest(payload)
        if actual_size != descriptor.size_bytes:
            checks.append(
                ArtifactCheckResult(
                    id=descriptor.id,
                    expected_size_bytes=descriptor.size_bytes,
                    actual_size_bytes=actual_size,
                    expected_sha256=descriptor.sha256,
                    actual_sha256=actual_sha256,
                    matched=False,
                    reason="artifact_size_mismatch",
                )
            )
            if first_artifact_failure is None:
                first_artifact_failure = "artifact_size_mismatch"
            continue
        if actual_sha256 != descriptor.sha256:
            checks.append(
                ArtifactCheckResult(
                    id=descriptor.id,
                    expected_size_bytes=descriptor.size_bytes,
                    actual_size_bytes=actual_size,
                    expected_sha256=descriptor.sha256,
                    actual_sha256=actual_sha256,
                    matched=False,
                    reason="artifact_hash_mismatch",
                )
            )
            if first_artifact_failure is None:
                first_artifact_failure = "artifact_hash_mismatch"
            continue
        checks.append(
            ArtifactCheckResult(
                id=descriptor.id,
                expected_size_bytes=descriptor.size_bytes,
                actual_size_bytes=actual_size,
                expected_sha256=descriptor.sha256,
                actual_sha256=actual_sha256,
                matched=True,
                reason="matched",
            )
        )

    artifact_checks = tuple(checks)
    if first_artifact_failure is not None:
        return _failed(
            status="invalid",
            reason=first_artifact_failure,
            detail=f"Artifact integrity check failed ({first_artifact_failure}).",
            manifest=manifest,
            key=trusted_key,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
            artifact_checks=artifact_checks,
        )

    signature_bytes = signature.signature_bytes()
    if trusted_key.mode == "simulated":
        verifier = MockEvidenceSigner() if mock_verifier is None else mock_verifier
        if not verifier.verify_bytes(trusted_key, canonical_bytes, signature_bytes):
            return _failed(
                status="invalid",
                reason="signature_invalid",
                detail="Simulated detached signature verification failed.",
                manifest=manifest,
                key=trusted_key,
                manifest_sha256=computed_sha256,
                manifest_bytes_length=bytes_length,
                artifact_checks=artifact_checks,
            )
        return VerificationResult(
            status="verified_simulated",
            verified=True,
            verified_pqc=False,
            mode="simulated",
            provider=trusted_key.provider,
            algorithm=trusted_key.algorithm,
            key_id=trusted_key.key_id,
            key_status=trusted_key.status,
            manifest_id=manifest.manifest_id,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
            reason="ok_simulated",
            detail="Canonical manifest, artifacts and simulated signature verified (not PQ-verified).",
            artifact_checks=artifact_checks,
        )

    if real_verifier is None:
        return _failed(
            status="provider_unavailable",
            reason="real_verifier_unavailable",
            detail="No real post-quantum signature verifier is configured in offline mode.",
            manifest=manifest,
            key=trusted_key,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
            artifact_checks=artifact_checks,
        )

    if not real_verifier.verify_bytes(trusted_key, canonical_bytes, signature_bytes):
        return _failed(
            status="invalid",
            reason="signature_invalid",
            detail="Real detached signature verification failed.",
            manifest=manifest,
            key=trusted_key,
            manifest_sha256=computed_sha256,
            manifest_bytes_length=bytes_length,
            artifact_checks=artifact_checks,
        )

    return VerificationResult(
        status="verified_pqc",
        verified=True,
        verified_pqc=True,
        mode="real",
        provider=trusted_key.provider,
        algorithm=trusted_key.algorithm,
        key_id=trusted_key.key_id,
        key_status=trusted_key.status,
        manifest_id=manifest.manifest_id,
        manifest_sha256=computed_sha256,
        manifest_bytes_length=bytes_length,
        reason="ok_pqc",
        detail="Canonical manifest, artifacts and trusted post-quantum signature verified.",
        artifact_checks=artifact_checks,
    )
