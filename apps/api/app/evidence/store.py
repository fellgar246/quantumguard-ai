"""PostgreSQL-backed signed evidence persistence, signing and verification."""

import logging
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import Request
from pydantic import Field
from sqlalchemy import RowMapping, text
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, audit, authorized, not_found
from app.cbom import CBOM_MEDIA_TYPE
from app.contracts import (
    Cursor,
    decode_uuid_cursor,
    encode_uuid_cursor,
    invalid_cursor,
)
from app.evidence.contracts import (
    ArtifactDescriptor,
    DetachedSignature,
    EvidenceManifest,
    EvidenceProvenance,
    EvidenceRecord,
    EvidenceSubjectKind,
    ExportedObjectRef,
    KeyId,
    ManifestSigner,
    ManifestSizeError,
    RelatedObjectRef,
    SigningAlgorithm,
    SigningMode,
    SigningProvider,
    canonical_manifest_bytes,
    describe_artifact,
    parse_detached_signature,
    parse_manifest,
)
from app.evidence.signing import (
    ArtifactCheckResult,
    EvidenceBinding,
    MockEvidenceSigner,
    VerificationReason,
    VerificationStatus,
    verify_signed_evidence,
)
from app.evidence.trust import (
    DEFAULT_LOCAL_MOCK_KEY_ID,
    KeyStatus,
    KeyTrustError,
    TrustedKeyRegistry,
)
from app.integrations.kms_signer import KmsEvidenceSigner, KmsProviderError
from app.knowledge.ingest import canonical_json
from app.scanner_contract import Digest
from app.scans import UtcTime

logger = logging.getLogger("uvicorn.error.quantumguard.evidence")

SignableSubjectKind = Literal["cbom_export", "remediation_reassessment"]
SIGN_ROLES: frozenset[Literal["admin", "analyst", "viewer"]] = frozenset(
    {"admin", "analyst"}
)
READ_ROLES: frozenset[Literal["admin", "analyst", "viewer"]] = frozenset(
    {"admin", "analyst", "viewer"}
)


class SignArtifactCommand(EvidenceRecord):
    subject_kind: SignableSubjectKind = Field(
        description="Type of stored evidence object referenced by the path id."
    )
    key_id: KeyId = Field(
        default=DEFAULT_LOCAL_MOCK_KEY_ID,
        description="Trusted key identifier from the operator registry.",
    )


class VerifyArtifactCommand(EvidenceRecord):
    require_real: bool = Field(
        default=False,
        description="When true, simulated signatures are rejected fail-closed.",
    )


class EvidencePermissions(EvidenceRecord):
    sign: bool
    verify: bool


class SignedArtifactSummary(EvidenceRecord):
    id: UUID
    application_id: UUID
    repository_id: UUID | None
    snapshot_id: str
    subject_kind: EvidenceSubjectKind
    subject_object_id: UUID
    manifest_sha256: Digest
    manifest_bytes_length: int
    key_id: KeyId
    provider: SigningProvider
    mode: SigningMode
    algorithm: SigningAlgorithm
    created_at: UtcTime
    signed_at: UtcTime


class SignedArtifactPage(EvidenceRecord):
    items: tuple[SignedArtifactSummary, ...]
    next_cursor: str | None


class SignedArtifactVerificationView(EvidenceRecord):
    signed_artifact_id: UUID
    status: VerificationStatus
    verified: bool
    verified_pqc: bool
    mode: SigningMode | None
    provider: SigningProvider | None
    algorithm: SigningAlgorithm | None
    key_id: str | None
    key_status: KeyStatus | None
    manifest_id: UUID | None
    manifest_sha256: str | None
    manifest_bytes_length: int | None
    reason: VerificationReason
    detail: str
    artifact_checks: tuple[ArtifactCheckResult, ...]
    checked_at: UtcTime


class SignedArtifactView(EvidenceRecord):
    id: UUID
    application_id: UUID
    repository_id: UUID | None
    snapshot_id: str
    source_run_id: UUID | None
    subject: ExportedObjectRef
    provenance: EvidenceProvenance
    manifest_sha256: Digest
    manifest_bytes_length: int
    artifacts: tuple[ArtifactDescriptor, ...]
    key_id: KeyId
    provider: SigningProvider
    mode: SigningMode
    algorithm: SigningAlgorithm
    created_by: UUID
    created_at: UtcTime
    signed_at: UtcTime
    signature_b64: str
    permissions: EvidencePermissions


def _build_cbom_evidence(
    session: Session,
    *,
    organization_id: UUID,
    cbom_version_id: UUID,
    manifest_id: UUID,
    signer: ManifestSigner,
    now: datetime,
) -> tuple[EvidenceManifest, dict[str, bytes]]:
    row = session.execute(
        text("""
            SELECT v.id, v.application_id, v.repository_id, v.expires_at,
                   p.artifact, p.metadata
            FROM quantumguard.cbom_versions AS v
            LEFT JOIN quantumguard.cbom_payloads AS p
                ON (p.organization_id, p.version_id) = (v.organization_id, v.id)
            WHERE v.organization_id = :org AND v.id = :id
        """),
        {"org": organization_id, "id": cbom_version_id},
    ).mappings().first()
    if row is None:
        raise not_found()
    if row["artifact"] is None or row["expires_at"] <= now:
        raise AccessError(
            410,
            "evidence_expired",
            "The CBOM export payload has expired and cannot be signed.",
            resource_id=cbom_version_id,
        )
    payload_bytes = bytes(row["artifact"])
    metadata: dict[str, Any] = row["metadata"]
    prov = metadata.get("provenance", {})
    profile = prov.get("profile", {})
    scan_id_raw = prov.get("scan_id")
    source_run_id = UUID(scan_id_raw) if isinstance(scan_id_raw, str) else None
    snapshot_id = str(prov["snapshot"])
    scanner_version = prov.get("scanner_version")
    spec_version = profile.get("spec_version")
    cbom_schema_version: Literal["1.7"] | None = (
        "1.7" if spec_version == "1.7" else None
    )

    descriptor = describe_artifact(
        artifact_id="cbom-export",
        kind="cbom",
        media_type=CBOM_MEDIA_TYPE,
        data=payload_bytes,
    )
    related: tuple[RelatedObjectRef, ...] = (
        (RelatedObjectRef(role="scan", object_id=source_run_id),)
        if source_run_id is not None
        else ()
    )
    manifest = EvidenceManifest(
        manifest_id=manifest_id,
        tenant_id=organization_id,
        application_id=row["application_id"],
        repository_id=row["repository_id"],
        snapshot_id=snapshot_id,
        source_run_id=source_run_id,
        subject=ExportedObjectRef(
            kind="cbom_export",
            object_id=cbom_version_id,
            related_ids=related,
        ),
        created_at=now,
        provenance=EvidenceProvenance(
            scanner_version=scanner_version if isinstance(scanner_version, str) else None,
            cbom_schema_version=cbom_schema_version,
        ),
        signer=signer,
        artifacts=(descriptor,),
    )
    return manifest, {descriptor.id: payload_bytes}


def _build_remediation_reassessment_evidence(
    session: Session,
    *,
    organization_id: UUID,
    remediation_id: UUID,
    manifest_id: UUID,
    signer: ManifestSigner,
    now: datetime,
) -> tuple[EvidenceManifest, dict[str, bytes]]:
    rem = session.execute(
        text("""
            SELECT id, approval_id, plan_id, application_id, repository_id, base_snapshot
            FROM quantumguard.remediations
            WHERE organization_id = :org AND id = :id
        """),
        {"org": organization_id, "id": remediation_id},
    ).mappings().first()
    if rem is None:
        raise not_found()

    events = {
        str(row["kind"]): row
        for row in session.execute(
            text("""
                SELECT kind, patch, result_snapshot, scan_id, from_version_id,
                       to_version_id, summary, occurred_at
                FROM quantumguard.remediation_events
                WHERE organization_id = :org AND remediation_id = :id
            """),
            {"org": organization_id, "id": remediation_id},
        ).mappings()
    }
    reassessed = events.get("reassessed")
    patched = events.get("patched")
    rescan = events.get("rescan_requested")
    if reassessed is None or patched is None:
        raise AccessError(
            409,
            "remediation_not_reassessed",
            "Only a reassessed lab remediation can be signed as reassessment evidence.",
            resource_id=remediation_id,
        )

    summary_payload = canonical_json(
        {
            "remediation_id": str(rem["id"]),
            "approval_id": str(rem["approval_id"]),
            "from_version_id": str(reassessed["from_version_id"]),
            "to_version_id": str(reassessed["to_version_id"]),
            "reassessed_at": reassessed["occurred_at"].astimezone(UTC).isoformat().replace("+00:00", "Z"),
            **reassessed["summary"],
        }
    ).encode("utf-8")
    patch_bytes = bytes(patched["patch"])

    d_summary = describe_artifact(
        artifact_id="reassessment-summary",
        kind="remediation_reassessment",
        media_type="application/json",
        data=summary_payload,
    )
    d_patch = describe_artifact(
        artifact_id="lab-patch",
        kind="remediation_patch",
        media_type="text/x-diff",
        data=patch_bytes,
    )

    related: list[RelatedObjectRef] = [
        RelatedObjectRef(role="approval", object_id=rem["approval_id"]),
        RelatedObjectRef(role="migration_plan", object_id=rem["plan_id"]),
        RelatedObjectRef(role="from_cbom_version", object_id=reassessed["from_version_id"]),
        RelatedObjectRef(role="to_cbom_version", object_id=reassessed["to_version_id"]),
    ]
    source_run_id: UUID | None = None
    if rescan is not None and rescan["scan_id"] is not None:
        source_run_id = rescan["scan_id"]
        related.append(RelatedObjectRef(role="rescan", object_id=rescan["scan_id"]))

    manifest = EvidenceManifest(
        manifest_id=manifest_id,
        tenant_id=organization_id,
        application_id=rem["application_id"],
        repository_id=rem["repository_id"],
        snapshot_id=str(patched["result_snapshot"]),
        source_run_id=source_run_id,
        subject=ExportedObjectRef(
            kind="remediation_reassessment",
            object_id=remediation_id,
            related_ids=tuple(related),
        ),
        created_at=now,
        provenance=EvidenceProvenance(cbom_schema_version="1.7"),
        signer=signer,
        artifacts=(d_summary, d_patch),
    )
    return manifest, {d_summary.id: summary_payload, d_patch.id: patch_bytes}


def _to_view(
    row: RowMapping,
    manifest: EvidenceManifest,
    signature: DetachedSignature,
    principal: Principal,
) -> SignedArtifactView:
    return SignedArtifactView(
        id=row["id"],
        application_id=row["application_id"],
        repository_id=row["repository_id"],
        snapshot_id=row["snapshot_id"],
        source_run_id=row["source_run_id"],
        subject=manifest.subject,
        provenance=manifest.provenance,
        manifest_sha256=row["manifest_sha256"],
        manifest_bytes_length=row["manifest_bytes_length"],
        artifacts=manifest.artifacts,
        key_id=row["key_id"],
        provider=row["provider"],
        mode=row["mode"],
        algorithm=row["algorithm"],
        created_by=row["created_by"],
        created_at=row["created_at"],
        signed_at=row["signed_at"],
        signature_b64=signature.signature_b64,
        permissions=EvidencePermissions(
            sign=principal.role in SIGN_ROLES,
            verify=principal.role in READ_ROLES,
        ),
    )


def sign_artifact(
    request: Request,
    *,
    object_id: UUID,
    command: SignArtifactCommand,
    registry: TrustedKeyRegistry,
    kms_signer: KmsEvidenceSigner | None = None,
) -> SignedArtifactView:
    with authorized(request) as (session, principal):
        if principal.role not in SIGN_ROLES:
            raise AccessError(
                403,
                "role_denied",
                "Signing evidence requires an administrator or analyst role.",
            )
        try:
            trusted_key = registry.resolve_for_signing(
                command.key_id, principal.organization_id
            )
        except KeyTrustError as error:
            status = 409 if error.code in {"key_revoked", "key_not_active"} else 422
            raise AccessError(status, error.code, str(error)) from None

        if trusted_key.provider == "aws_kms" and kms_signer is None:
            raise AccessError(
                503,
                "signing_provider_unavailable",
                "Real cloud KMS signing is not enabled in this offline environment.",
            )

        now = datetime.now(UTC)
        manifest_id = uuid4()
        signer = ManifestSigner(
            key_id=trusted_key.key_id,
            provider=trusted_key.provider,
            mode=trusted_key.mode,
            algorithm=trusted_key.algorithm,
        )

        if command.subject_kind == "cbom_export":
            manifest, payloads = _build_cbom_evidence(
                session,
                organization_id=principal.organization_id,
                cbom_version_id=object_id,
                manifest_id=manifest_id,
                signer=signer,
                now=now,
            )
        else:
            manifest, payloads = _build_remediation_reassessment_evidence(
                session,
                organization_id=principal.organization_id,
                remediation_id=object_id,
                manifest_id=manifest_id,
                signer=signer,
                now=now,
            )

        try:
            canonical_bytes = canonical_manifest_bytes(manifest)
            if trusted_key.provider == "aws_kms":
                if kms_signer is None:
                    raise AccessError(
                        503,
                        "signing_provider_unavailable",
                        "Real cloud KMS signing is not enabled in this offline environment.",
                    )
                signature = kms_signer.sign(manifest, registry, signed_at=now)
            else:
                signature = MockEvidenceSigner().sign(
                    manifest, registry, signed_at=now
                )
        except ManifestSizeError as error:
            raise AccessError(422, "manifest_oversize", str(error)) from None
        except KeyTrustError as error:
            raise AccessError(422, error.code, str(error)) from None
        except KmsProviderError as error:
            raise AccessError(503, error.code, error.detail) from None

        signature_bytes = signature.model_dump_json().encode("utf-8")
        session.execute(
            text("""
                INSERT INTO quantumguard.signed_artifacts (
                    organization_id, id, application_id, repository_id, snapshot_id,
                    source_run_id, subject_kind, subject_object_id, manifest_bytes,
                    manifest_sha256, manifest_bytes_length, key_id, provider, mode,
                    algorithm, created_by, created_at
                ) VALUES (
                    :org, :id, :app, :repo, :snapshot, :run_id, :subject_kind,
                    :subject_object_id, :manifest_bytes, :manifest_sha256,
                    :manifest_len, :key_id, :provider, :mode, :algorithm,
                    :created_by, :created_at
                )
            """),
            {
                "org": principal.organization_id,
                "id": manifest.manifest_id,
                "app": manifest.application_id,
                "repo": manifest.repository_id,
                "snapshot": manifest.snapshot_id,
                "run_id": manifest.source_run_id,
                "subject_kind": manifest.subject.kind,
                "subject_object_id": manifest.subject.object_id,
                "manifest_bytes": canonical_bytes,
                "manifest_sha256": signature.manifest_sha256,
                "manifest_len": len(canonical_bytes),
                "key_id": signature.key_id,
                "provider": signature.provider,
                "mode": signature.mode,
                "algorithm": signature.algorithm,
                "created_by": principal.user_id,
                "created_at": now,
            },
        )
        for descriptor in manifest.artifacts:
            session.execute(
                text("""
                    INSERT INTO quantumguard.signed_artifact_payloads (
                        organization_id, signed_artifact_id, artifact_id, kind,
                        media_type, size_bytes, sha256, payload
                    ) VALUES (
                        :org, :signed_id, :artifact_id, :kind, :media_type,
                        :size_bytes, :sha256, :payload
                    )
                """),
                {
                    "org": principal.organization_id,
                    "signed_id": manifest.manifest_id,
                    "artifact_id": descriptor.id,
                    "kind": descriptor.kind,
                    "media_type": descriptor.media_type,
                    "size_bytes": descriptor.size_bytes,
                    "sha256": descriptor.sha256,
                    "payload": payloads[descriptor.id],
                },
            )
        session.execute(
            text("""
                INSERT INTO quantumguard.artifact_signatures (
                    organization_id, signed_artifact_id, signature_bytes,
                    manifest_sha256, key_id, provider, mode, algorithm,
                    signed_by, signed_at
                ) VALUES (
                    :org, :signed_id, :sig_bytes, :manifest_sha256, :key_id,
                    :provider, :mode, :algorithm, :signed_by, :signed_at
                )
            """),
            {
                "org": principal.organization_id,
                "signed_id": manifest.manifest_id,
                "sig_bytes": signature_bytes,
                "manifest_sha256": signature.manifest_sha256,
                "key_id": signature.key_id,
                "provider": signature.provider,
                "mode": signature.mode,
                "algorithm": signature.algorithm,
                "signed_by": principal.user_id,
                "signed_at": signature.signed_at,
            },
        )
        audit(
            session,
            request,
            "artifact.signed",
            outcome="success",
            resource_id=manifest.manifest_id,
        )
        logger.info(
            "artifact.signed id=%s mode=%s provider=%s bytes=%d",
            manifest.manifest_id,
            signature.mode,
            signature.provider,
            len(canonical_bytes),
        )
        row = session.execute(
            text("""
                SELECT a.id, a.application_id, a.repository_id, a.snapshot_id,
                       a.source_run_id, a.manifest_sha256, a.manifest_bytes_length,
                       a.key_id, a.provider, a.mode, a.algorithm, a.created_by,
                       a.created_at, s.signed_at
                FROM quantumguard.signed_artifacts AS a
                JOIN quantumguard.artifact_signatures AS s
                    ON (s.organization_id, s.signed_artifact_id) = (a.organization_id, a.id)
                WHERE a.organization_id = :org AND a.id = :id
            """),
            {"org": principal.organization_id, "id": manifest.manifest_id},
        ).mappings().one()
        return _to_view(row, manifest, signature, principal)


def _stored_artifact(
    session: Session, organization_id: UUID, signed_artifact_id: UUID
) -> RowMapping:
    row = (
        session.execute(
            text("""
            SELECT a.id, a.application_id, a.repository_id, a.snapshot_id,
                   a.source_run_id, a.subject_kind, a.subject_object_id,
                   a.manifest_bytes, a.manifest_sha256, a.manifest_bytes_length,
                   a.key_id, a.provider, a.mode, a.algorithm, a.created_by, a.created_at,
                   s.signature_bytes, s.signed_at
            FROM quantumguard.signed_artifacts AS a
            JOIN quantumguard.artifact_signatures AS s
                ON (s.organization_id, s.signed_artifact_id) = (a.organization_id, a.id)
            WHERE a.organization_id = :org AND a.id = :id
        """),
            {"org": organization_id, "id": signed_artifact_id},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise not_found()
    return row


def _binding_for(row: RowMapping, organization_id: UUID) -> EvidenceBinding:
    return EvidenceBinding(
        tenant_id=organization_id,
        manifest_id=row["id"],
        application_id=row["application_id"],
        repository_id=row["repository_id"],
        snapshot_id=row["snapshot_id"],
        source_run_id=row["source_run_id"],
        subject_kind=row["subject_kind"],
        subject_object_id=row["subject_object_id"],
    )


def read_signed_artifact(
    request: Request, *, signed_artifact_id: UUID
) -> SignedArtifactView:
    with authorized(request) as (session, principal):
        row = _stored_artifact(session, principal.organization_id, signed_artifact_id)
        try:
            manifest = parse_manifest(bytes(row["manifest_bytes"]))
            signature = parse_detached_signature(bytes(row["signature_bytes"]))
        except ValueError:
            raise AccessError(
                409, "evidence_record_invalid", "Stored evidence could not be read."
            ) from None
        if (
            not _binding_for(row, principal.organization_id).matches(manifest)
            or signature.manifest_id != manifest.manifest_id
        ):
            raise AccessError(
                409,
                "manifest_record_mismatch",
                "Manifest does not match the stored evidence record.",
            )
        return _to_view(row, manifest, signature, principal)


def list_signed_artifacts(
    request: Request,
    *,
    application_id: UUID | None = None,
    subject_kind: EvidenceSubjectKind | None = None,
    limit: Annotated[int, Field(ge=1, le=100)] = 25,
    cursor: Cursor | None = None,
) -> SignedArtifactPage:
    with authorized(request) as (session, principal):
        cursor_key = f"signed-artifacts:{application_id or ''}:{subject_kind or ''}"
        cursor_created: datetime | None = None
        cursor_id: UUID | None = None
        if cursor is not None:
            cursor_id = decode_uuid_cursor(cursor, principal, cursor_key)
            if cursor_id is None:
                raise invalid_cursor()
            position = session.execute(
                text("""
                    SELECT created_at FROM quantumguard.signed_artifacts
                    WHERE organization_id = :org AND id = :id
                """),
                {"org": principal.organization_id, "id": cursor_id},
            ).scalar_one_or_none()
            if position is None:
                raise invalid_cursor()
            cursor_created = position

        rows = session.execute(
            text("""
                SELECT a.id, a.application_id, a.repository_id, a.snapshot_id,
                       a.subject_kind, a.subject_object_id, a.manifest_sha256,
                       a.manifest_bytes_length, a.key_id, a.provider, a.mode,
                       a.algorithm, a.created_at, s.signed_at
                FROM quantumguard.signed_artifacts AS a
                JOIN quantumguard.artifact_signatures AS s
                    ON (s.organization_id, s.signed_artifact_id) = (a.organization_id, a.id)
                WHERE a.organization_id = :org
                  AND (CAST(:app AS uuid) IS NULL OR a.application_id = CAST(:app AS uuid))
                  AND (CAST(:kind AS text) IS NULL OR a.subject_kind = CAST(:kind AS text))
                  AND (
                      CAST(:cursor_created AS timestamptz) IS NULL
                      OR (a.created_at, a.id) < (CAST(:cursor_created AS timestamptz), CAST(:cursor_id AS uuid))
                  )
                ORDER BY a.created_at DESC, a.id DESC
                LIMIT :limit
            """),
            {
                "org": principal.organization_id,
                "app": application_id,
                "kind": subject_kind,
                "cursor_created": cursor_created,
                "cursor_id": cursor_id,
                "limit": limit + 1,
            },
        ).mappings().all()

        has_more = len(rows) > limit
        page_rows = rows[:limit]
        items = tuple(
            SignedArtifactSummary(
                id=row["id"],
                application_id=row["application_id"],
                repository_id=row["repository_id"],
                snapshot_id=row["snapshot_id"],
                subject_kind=row["subject_kind"],
                subject_object_id=row["subject_object_id"],
                manifest_sha256=row["manifest_sha256"],
                manifest_bytes_length=row["manifest_bytes_length"],
                key_id=row["key_id"],
                provider=row["provider"],
                mode=row["mode"],
                algorithm=row["algorithm"],
                created_at=row["created_at"],
                signed_at=row["signed_at"],
            )
            for row in page_rows
        )
        next_cursor = (
            encode_uuid_cursor(page_rows[-1]["id"], principal, cursor_key)
            if has_more and page_rows
            else None
        )
        return SignedArtifactPage(items=items, next_cursor=next_cursor)


def verify_stored_artifact(
    request: Request,
    *,
    signed_artifact_id: UUID,
    require_real: bool,
    registry: TrustedKeyRegistry,
    kms_signer: KmsEvidenceSigner | None = None,
) -> SignedArtifactVerificationView:
    with authorized(request) as (session, principal):
        row = _stored_artifact(session, principal.organization_id, signed_artifact_id)

        payload_rows = (
            session.execute(
                text("""
                SELECT artifact_id, payload
                FROM quantumguard.signed_artifact_payloads
                WHERE organization_id = :org AND signed_artifact_id = :id
            """),
                {"org": principal.organization_id, "id": signed_artifact_id},
            )
            .mappings()
            .all()
        )
        artifacts = {
            str(item["artifact_id"]): bytes(item["payload"]) for item in payload_rows
        }

        try:
            result = verify_signed_evidence(
                manifest_raw=bytes(row["manifest_bytes"]),
                signature_raw=bytes(row["signature_bytes"]),
                artifacts=artifacts,
                registry=registry,
                require_real=require_real,
                real_verifier=kms_signer,
                expected_binding=_binding_for(row, principal.organization_id),
            )
        except KmsProviderError as error:
            audit(
                session,
                request,
                "artifact.verified",
                outcome="denied",
                resource_id=signed_artifact_id,
            )
            raise AccessError(503, error.code, error.detail) from None
        checked_at = datetime.now(UTC)
        audit(
            session,
            request,
            "artifact.verified",
            outcome="success" if result.verified else "denied",
            resource_id=signed_artifact_id,
        )
        logger.info(
            "artifact.verified id=%s status=%s reason=%s mode=%s",
            signed_artifact_id,
            result.status,
            result.reason,
            result.mode,
        )
        return SignedArtifactVerificationView(
            signed_artifact_id=signed_artifact_id,
            status=result.status,
            verified=result.verified,
            verified_pqc=result.verified_pqc,
            mode=result.mode,
            provider=result.provider,
            algorithm=result.algorithm,
            key_id=result.key_id,
            key_status=result.key_status,
            manifest_id=result.manifest_id,
            manifest_sha256=result.manifest_sha256,
            manifest_bytes_length=result.manifest_bytes_length,
            reason=result.reason,
            detail=result.detail,
            artifact_checks=result.artifact_checks,
            checked_at=checked_at,
        )
