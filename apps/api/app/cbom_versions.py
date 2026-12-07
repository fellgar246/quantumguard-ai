"""Publish, list, compare and download immutable CBOM versions."""

import json
import logging
from collections import Counter
from datetime import timedelta
from hashlib import sha256
from time import perf_counter
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import RowMapping, text
from sqlalchemy.orm import Session

from app.access import AccessError, audit, not_found
from app.assets import application_record
from app.cbom import CBOM_MEDIA_TYPE, MAPPING_VERSION, canonical_json
from app.cbom.validation import SCHEMA_BUNDLE_DIGEST, SPEC_VERSION, InvalidCBOM
from app.contracts import API_PREFIX, Cursor, CursorQuery, Snapshot, encode_text_cursor
from app.scanner_contract import Coverage, Digest, DiscoveryWarning, FormatCoverage
from app.scans import (
    CSRF_HEADER,
    ORIGIN_HEADER,
    SESSION_SECURITY,
    WORKSPACE_HEADER,
    PublishedScanStatus,
    ScanEvidenceSource,
    UtcTime,
    history_position,
    read_scan_evidence_source,
    scan_access,
)

router = APIRouter(prefix=API_PREFIX, tags=["CBOM versions"])
logger = logging.getLogger("uvicorn.error.quantumguard.cbom")
READ_SECURITY = {"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]}
WRITE_SECURITY = {"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER]}
VERSION_LOCATION = {"Location": {"required": True, "schema": {"type": "string", "format": "uri-reference"}}}
AssetChangeKind = Literal["added", "modified", "not_observed"]


class VersionCoverage(BaseModel):
    status: PublishedScanStatus
    coverage: Coverage
    language_coverage: list[FormatCoverage]
    warnings: list[DiscoveryWarning]


class VersionProfile(BaseModel):
    spec_version: str
    schema_bundle_digest: Digest
    mapping_version: str
    report_schema: str
    registry_digest: Digest


class VersionProvenance(BaseModel):
    scan_id: UUID
    scan_finished_at: UtcTime
    snapshot: Snapshot
    input_manifest_digest: Digest
    processed_manifest_digest: Digest
    scanner_version: str
    config_hash: Digest
    registry_version: str
    profile: VersionProfile


class VersionMetadata(BaseModel):
    provenance: VersionProvenance
    coverage: VersionCoverage


class CBOMVersion(VersionMetadata):
    id: UUID
    application_id: UUID
    repository_id: UUID
    published_at: UtcTime
    expires_at: UtcTime
    artifact_sha256: Digest
    semantic_digest: Digest
    coverage_digest: Digest
    asset_count: Annotated[int, Field(ge=0, le=4096)]


class VersionHistoryQuery(CursorQuery):
    application_id: UUID
    repository_id: UUID | None = None


class VersionHistory(BaseModel):
    items: Annotated[list[CBOMVersion], Field(max_length=100)]
    next_cursor: Cursor | None


class CoverageComparison(BaseModel):
    assessment: Literal["regressed", "unknown"]
    reasons: list[Literal["target_partial", "increased_limitations", "detector_changed", "scope_unverified"]]
    before: VersionCoverage
    after: VersionCoverage


class AssetChange(BaseModel):
    bom_ref: str
    change: AssetChangeKind
    before: dict[str, Any] | None
    after: dict[str, Any] | None


class CBOMComparison(BaseModel):
    from_id: UUID
    to_id: UUID
    coverage: CoverageComparison
    changes: Annotated[list[AssetChange], Field(max_length=8192)]


def digest(content: bytes) -> str:
    return f"sha256:{sha256(content).hexdigest()}"


def canonical_digest(value: object) -> str:
    return digest(canonical_json(value).encode("utf-8"))


def components(content: bytes) -> dict[str, dict[str, Any]]:
    document = json.loads(content)
    assets: dict[str, dict[str, Any]] = {}
    for component in document["components"]:
        if "properties" in component:
            component["properties"].sort(key=lambda prop: (prop["name"], prop.get("value", "")))
        assets[component["bom-ref"]] = component
    return assets


def warning_counts(coverage: VersionCoverage) -> Counter[str]:
    counts: Counter[str] = Counter()
    for warning in coverage.warnings:
        counts[warning.code] += warning.count
    return counts


def storage_metadata(scan: ScanEvidenceSource, scan_id: UUID) -> VersionMetadata:
    report = scan.report
    return VersionMetadata(
        provenance=VersionProvenance(
            scan_id=scan_id, scan_finished_at=scan.finished_at, snapshot=scan.snapshot,
            input_manifest_digest=report.input_manifest_digest,
            processed_manifest_digest=report.processed_manifest_digest,
            scanner_version=report.scanner_version, config_hash=report.config_hash,
            registry_version=report.registry_version,
            profile=VersionProfile(
                spec_version=SPEC_VERSION, schema_bundle_digest=SCHEMA_BUNDLE_DIGEST,
                mapping_version=MAPPING_VERSION, report_schema=report.schema_version,
                registry_digest=report.registry_digest,
            ),
        ),
        coverage=VersionCoverage(
            status=scan.status, coverage=report.coverage,
            language_coverage=sorted(report.language_coverage, key=lambda row: row.language),
            warnings=sorted(report.warnings, key=lambda warning: (warning.code, warning.count)),
        ),
    )


def version_record(row: RowMapping) -> CBOMVersion:
    if row["expired"]:
        raise AccessError(410, "cbom_expired", "The CBOM artifact retention period has ended.")
    if row["metadata"] is None:
        raise RuntimeError("The live CBOM payload is unavailable.")
    return CBOMVersion.model_validate({**row["metadata"], **row})


def read_versions(
    session: Session, organization_id: UUID, ids: list[UUID], *, with_artifact: bool = False,
    export_user_id: UUID | None = None,
) -> dict[UUID, RowMapping]:
    rows = session.execute(
        text("""
        SELECT version.id, version.application_id, version.repository_id, version.published_at, version.expires_at,
            version.expires_at <= statement_timestamp() AS expired, payload.metadata, permission.granted,
            CASE WHEN :with_artifact AND (CAST(:export_user_id AS uuid) IS NULL OR permission.granted)
                 THEN payload.artifact END AS artifact,
            payload.artifact_sha256, payload.semantic_digest, payload.coverage_digest, payload.asset_count
        FROM quantumguard.cbom_versions AS version
        LEFT JOIN quantumguard.cbom_payloads AS payload
            ON (payload.organization_id, payload.version_id) = (version.organization_id, version.id)
        CROSS JOIN LATERAL (
            SELECT EXISTS (
                SELECT 1 FROM quantumguard.cbom_export_grants AS grant_row
                WHERE (grant_row.organization_id, grant_row.application_id, grant_row.repository_id)
                      = (version.organization_id, version.application_id, version.repository_id)
                    AND grant_row.user_id = CAST(:export_user_id AS uuid)
                    AND grant_row.expires_at > statement_timestamp()
            ) AS granted
        ) AS permission
        WHERE version.organization_id = :organization_id AND version.id = ANY(CAST(:ids AS uuid[]))
        """),
        {"organization_id": organization_id, "ids": ids, "with_artifact": with_artifact, "export_user_id": export_user_id},
    ).mappings()
    found = {row["id"]: row for row in rows}
    if set(found) != set(ids):
        raise not_found()
    return found


def lock_publication(session: Session, namespace: int, key: str) -> None:
    session.execute(text("SELECT pg_advisory_xact_lock(:namespace, hashtext(:key))"), {"namespace": namespace, "key": key})


def publish_version(session: Session, organization_id: UUID, scan_id: UUID) -> tuple[CBOMVersion, bool]:
    scope = {"organization_id": organization_id, "scan_id": scan_id}
    lock_publication(session, 1, f"{organization_id}/{scan_id}")
    scan = read_scan_evidence_source(session, organization_id, scan_id)
    linked = session.scalar(text("""
        SELECT version_id FROM quantumguard.cbom_sources
        WHERE organization_id = :organization_id AND scan_id = :scan_id
        """), scope)
    if linked is not None:
        return version_record(read_versions(session, organization_id, [linked])[linked]), False

    artifact = scan.render()
    assets = components(artifact)
    metadata = storage_metadata(scan, scan_id)
    semantic_digest = canonical_digest({"version": 1, "components": [assets[key] for key in sorted(assets)], "relationships": []})
    coverage = metadata.coverage.model_dump(exclude={"warnings"}, mode="json")
    coverage_digest = canonical_digest({**coverage, "warnings": warning_counts(metadata.coverage)})
    fingerprint = canonical_digest({
        "version": 1, "organization_id": str(organization_id),
        "application_id": str(scan.application_id), "repository_id": str(scan.repository_id),
        "provenance": metadata.provenance.model_dump(exclude={"scan_id", "scan_finished_at"}, mode="json"),
        "semantic_digest": semantic_digest, "coverage_digest": coverage_digest,
    })
    lock_publication(session, 2, f"{organization_id}/{fingerprint}")

    policy = session.execute(text("""
        SELECT statement_timestamp() AS published_at, org.artifact_retention_days, org.audit_retention_days,
            run.evidence_expires_at
        FROM quantumguard.organizations AS org
        JOIN quantumguard.scan_runs AS run ON run.organization_id = org.id
        JOIN quantumguard.scan_reports AS report USING (organization_id, scan_id)
        WHERE org.id = :organization_id AND run.scan_id = :scan_id
            AND run.evidence_expires_at > statement_timestamp()
        """), scope).mappings().one_or_none()
    if policy is None:
        raise AccessError(410, "evidence_expired", "The evidence retention period has ended.")

    version_id = session.scalar(text("""
        SELECT payload.version_id FROM quantumguard.cbom_payloads AS payload
        JOIN quantumguard.cbom_versions AS version
            ON (version.organization_id, version.id) = (payload.organization_id, payload.version_id)
        WHERE payload.organization_id = :organization_id AND payload.fingerprint = :fingerprint
            AND version.application_id = :application_id AND version.repository_id = :repository_id
            AND version.expires_at > statement_timestamp()
        """), {**scope, "fingerprint": fingerprint, "application_id": scan.application_id, "repository_id": scan.repository_id})
    created = version_id is None
    if created:
        days = policy["artifact_retention_days"]
        if not days:
            raise AccessError(409, "artifact_retention_disabled", "This organization does not retain new CBOM artifacts.")
        version_id = uuid4()
        published_at = policy["published_at"]
        expires_at = published_at + timedelta(days=days)
        session.execute(text("""
            INSERT INTO quantumguard.cbom_versions
                (organization_id, id, application_id, repository_id, published_at, expires_at, marker_expires_at)
            VALUES (:organization_id, :id, :application_id, :repository_id, :published_at, :expires_at, :marker_expires_at)
            """), {
            **scope, "id": version_id, "application_id": scan.application_id, "repository_id": scan.repository_id,
            "published_at": published_at, "expires_at": expires_at,
            "marker_expires_at": expires_at + timedelta(days=policy["audit_retention_days"]),
        })
        session.execute(text("""
            INSERT INTO quantumguard.cbom_payloads
                (organization_id, version_id, fingerprint, artifact, artifact_sha256, semantic_digest,
                 coverage_digest, asset_count, metadata)
            VALUES (:organization_id, :version_id, :fingerprint, :artifact, :artifact_sha256, :semantic_digest,
                :coverage_digest, :asset_count, CAST(:metadata AS jsonb))
            """), {
            **scope, "version_id": version_id, "fingerprint": fingerprint, "artifact": artifact,
            "artifact_sha256": digest(artifact), "semantic_digest": semantic_digest, "coverage_digest": coverage_digest,
            "asset_count": len(assets), "metadata": metadata.model_dump_json(),
        })

    session.execute(text("""
        INSERT INTO quantumguard.cbom_sources (organization_id, scan_id, version_id, evidence_expires_at)
        VALUES (:organization_id, :scan_id, :version_id, :evidence_expires_at)
        """), {**scope, "version_id": version_id, "evidence_expires_at": policy["evidence_expires_at"]})
    return version_record(read_versions(session, organization_id, [version_id])[version_id]), created


@router.post(
    "/scans/{scan_id}/cbom-versions", status_code=201, operation_id="publishCBOMVersion",
    summary="Publish a retained scan as an immutable CBOM version",
    description="Returns 200 for an equivalent live version and 201 for a new version. Reuse preserves the original bytes and expiry.",
    responses={
        200: {"model": CBOMVersion, "description": "Equivalent live version.", "headers": VERSION_LOCATION},
        201: {"description": "Created immutable version.", "headers": VERSION_LOCATION},
    },
    openapi_extra=WRITE_SECURITY,
)
def publish_scan_cbom(scan_id: UUID, request: Request, response: Response) -> CBOMVersion:
    try:
        with scan_access(request) as (session, principal):
            version, created = publish_version(session, principal.organization_id, scan_id)
            if created:
                audit(session, request, "cbom.published", resource_id=version.id)
    except InvalidCBOM:
        logger.warning("cbom_publication_rejected outcome=invalid_artifact correlation_id=%s", request.state.correlation_id)
        raise
    logger.info(
        "cbom_publication outcome=%s schema_version=%s mapping_version=%s expires_at=%s correlation_id=%s",
        "created" if created else "reused", version.provenance.profile.spec_version,
        version.provenance.profile.mapping_version, version.expires_at.isoformat(), request.state.correlation_id,
    )
    response.status_code = 201 if created else 200
    response.headers["Location"] = f"{API_PREFIX}/cboms/{version.id}"
    return version


@router.get("/cboms", operation_id="listCBOMVersions", summary="List live CBOM versions", openapi_extra=READ_SECURITY)
def list_cbom_versions(request: Request, query: Annotated[VersionHistoryQuery, Query()]) -> VersionHistory:
    with scan_access(request) as (session, principal):
        application_record(session, principal, query.application_id)
        key = f"{API_PREFIX}/cboms?application_id={query.application_id}&repository_id={query.repository_id or ''}"
        published_at, version_id = history_position(query.cursor, principal, key)
        rows = session.execute(text("""
            SELECT version.id, version.application_id, version.repository_id, version.published_at,
                version.expires_at, false AS expired, payload.metadata, payload.artifact_sha256,
                payload.semantic_digest, payload.coverage_digest, payload.asset_count
            FROM quantumguard.cbom_versions AS version
            JOIN quantumguard.cbom_payloads AS payload
                ON (payload.organization_id, payload.version_id) = (version.organization_id, version.id)
            WHERE version.organization_id = :organization_id AND version.application_id = :application_id
                AND (CAST(:repository_id AS uuid) IS NULL OR version.repository_id = :repository_id)
                AND version.expires_at > statement_timestamp()
                AND (CAST(:published_at AS timestamptz) IS NULL
                    OR (version.published_at, version.id) < (:published_at, CAST(:version_id AS uuid)))
            ORDER BY version.published_at DESC, version.id DESC LIMIT :limit
            """), {
            "organization_id": principal.organization_id, "application_id": query.application_id,
            "repository_id": query.repository_id, "published_at": published_at, "version_id": version_id,
            "limit": query.limit + 1,
        }).mappings().all()
        items = [version_record(row) for row in rows[:query.limit]]
        cursor = None
        if len(rows) > query.limit:
            last = items[-1]
            cursor = encode_text_cursor(f"{last.published_at.isoformat()}/{last.id}", principal, key)
    return VersionHistory(items=items, next_cursor=cursor)


def checked_artifact(row: RowMapping, version: CBOMVersion) -> bytes:
    content = bytes(row["artifact"])
    if digest(content) != version.artifact_sha256:
        raise RuntimeError("The stored CBOM artifact failed integrity verification.")
    return content


def compare_coverage(before: CBOMVersion, after: CBOMVersion) -> CoverageComparison:
    old, new = before.coverage, after.coverage
    reasons: list[Literal["target_partial", "increased_limitations", "detector_changed", "scope_unverified"]] = []
    if old.status == "completed" and new.status == "partial":
        reasons.append("target_partial")
    same_detector = (before.provenance.scanner_version, before.provenance.config_hash) == (
        after.provenance.scanner_version, after.provenance.config_hash,
    )
    if same_detector and (
        warning_counts(new) - warning_counts(old)
        or any(
            getattr(right, field) > getattr(left, field)
            for left, right in zip(old.language_coverage, new.language_coverage, strict=True)
            for field in ("files_skipped", "limited_files", "parse_errors", "parser_failures", "unsupported_files")
        )
    ):
        reasons.append("increased_limitations")
    regressed = bool(reasons)
    if not same_detector:
        reasons.append("detector_changed")
    # Report 1.3 stores counters, without a trusted cross-snapshot scope attestation.
    reasons.append("scope_unverified")
    return CoverageComparison(assessment="regressed" if regressed else "unknown", reasons=reasons, before=old, after=new)


def compare_versions(from_row: RowMapping, to_row: RowMapping) -> CBOMComparison:
    before, after = version_record(from_row), version_record(to_row)
    if (before.application_id, before.repository_id) != (after.application_id, after.repository_id):
        raise AccessError(409, "cbom_scope_mismatch", "Select CBOM versions from the same application and repository.")
    profile = before.provenance.profile
    if (
        profile != after.provenance.profile
        or (profile.spec_version, profile.schema_bundle_digest, profile.mapping_version, profile.report_schema)
        != (SPEC_VERSION, SCHEMA_BUNDLE_DIGEST, MAPPING_VERSION, "1.3")
    ):
        raise AccessError(409, "cbom_incompatible", "These CBOM versions use incompatible comparison profiles.")
    old = components(checked_artifact(from_row, before))
    new = components(checked_artifact(to_row, after))
    changes: list[AssetChange] = []
    for ref in sorted(old.keys() | new.keys()):
        previous, current = old.get(ref), new.get(ref)
        if previous == current:
            continue
        change: AssetChangeKind
        if previous is None:
            change = "added"
        elif current is None:
            change = "not_observed"
        else:
            change = "modified"
        changes.append(AssetChange(bom_ref=ref, change=change, before=previous, after=current))
    return CBOMComparison(from_id=before.id, to_id=after.id, coverage=compare_coverage(before, after), changes=changes)


@router.get("/cboms/diff", operation_id="compareCBOMVersions", summary="Compare two live CBOM versions", openapi_extra=READ_SECURITY)
def compare_cbom_versions(request: Request, from_id: UUID, to_id: UUID) -> CBOMComparison:
    started = perf_counter()
    try:
        with scan_access(request) as (session, principal):
            rows = read_versions(session, principal.organization_id, [from_id, to_id], with_artifact=True)
        comparison = compare_versions(rows[from_id], rows[to_id])
    except AccessError as error:
        logger.info("cbom_comparison outcome=%s duration_ms=%.1f correlation_id=%s",
                    error.code, (perf_counter() - started) * 1_000, request.state.correlation_id)
        raise
    logger.info("cbom_comparison outcome=success coverage=%s change_count=%d duration_ms=%.1f correlation_id=%s",
                comparison.coverage.assessment, len(comparison.changes), (perf_counter() - started) * 1_000,
                request.state.correlation_id)
    return comparison


@router.get("/cboms/{version_id}", operation_id="getCBOMVersion", summary="Read CBOM version metadata", openapi_extra=READ_SECURITY)
def get_cbom_version(version_id: UUID, request: Request) -> CBOMVersion:
    with scan_access(request) as (session, principal):
        return version_record(read_versions(session, principal.organization_id, [version_id])[version_id])


@router.get(
    "/cboms/{version_id}/download", operation_id="downloadCBOMVersion",
    summary="Download a stored CycloneDX artifact with a scoped export grant", response_class=Response,
    responses={200: {
        "description": "Immutable CycloneDX JSON attachment.",
        "content": {CBOM_MEDIA_TYPE: {"schema": {"type": "object"}}},
        "headers": {"Content-Disposition": {"schema": {"type": "string"}}},
    }},
    openapi_extra=READ_SECURITY,
)
def download_cbom_version(version_id: UUID, request: Request) -> Response:
    with scan_access(request) as (session, principal):
        row = read_versions(
            session, principal.organization_id, [version_id], with_artifact=True, export_user_id=principal.user_id,
        )[version_id]
        if not row["granted"]:
            raise AccessError(403, "cbom_export_denied", "An active export grant is required for this repository.")
        content = checked_artifact(row, version_record(row))
    return Response(content, media_type=CBOM_MEDIA_TYPE, headers={"Content-Disposition": f'attachment; filename="cbom-{version_id}.json"'})
