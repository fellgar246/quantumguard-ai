"""Expose scoped asset aggregates from a selected scan's retained evidence."""

from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.auth import Command
from app.contracts import (
    API_PREFIX,
    Cursor,
    CursorQuery,
    Snapshot,
    decode_text_cursor,
    encode_text_cursor,
    invalid_cursor,
)
from app.scanner_contract import AssetType, Digest, UsageLevel
from app.scans import (
    SESSION_SECURITY,
    WORKSPACE_HEADER,
    PublishedScanStatus,
    require_readable_evidence,
    scan_access,
)

router = APIRouter(prefix=f"{API_PREFIX}/applications", tags=["Inventory"])
ObservationCount = Annotated[int, Field(ge=1, le=4096)]


class InventoryQuery(CursorQuery):
    scan_id: UUID
    asset_type: AssetType | None = None


class InventoryItem(Command):
    asset_id: Digest
    asset_type: AssetType
    label: Annotated[str, Field(min_length=1, max_length=128)]
    source_count: ObservationCount
    usage_count: ObservationCount
    usage_levels: Annotated[
        list[UsageLevel],
        Field(min_length=1, max_length=4, json_schema_extra={"uniqueItems": True}),
    ]


class InventoryPage(Command):
    scan_id: UUID
    snapshot: Snapshot
    scan_status: PublishedScanStatus
    items: Annotated[list[InventoryItem], Field(max_length=100)]
    next_cursor: Cursor | None


@dataclass(frozen=True)
class InventorySlice:
    snapshot: str
    scan_status: PublishedScanStatus
    items: list[InventoryItem]
    has_more: bool


def read_inventory(
    session: Session,
    *,
    organization_id: UUID,
    application_id: UUID,
    scan_id: UUID,
    asset_type: AssetType | None,
    limit: int,
    position: str | None = "",
) -> InventorySlice:
    # Keep scope and expiry checks in the same snapshot as the aggregates.
    rows = (
        session.execute(
            text("""
            SELECT job.status, job.snapshot, run.evidence_expires_at <= statement_timestamp() AS expired,
                stored.scan_id IS NOT NULL AS retained, page.*
            FROM quantumguard.scan_jobs AS job
            LEFT JOIN quantumguard.scan_runs AS run
                ON (run.organization_id, run.scan_id) = (job.organization_id, job.id)
            LEFT JOIN quantumguard.scan_reports AS stored
                ON (stored.organization_id, stored.scan_id) = (job.organization_id, job.id)
                AND run.evidence_expires_at > statement_timestamp()
            LEFT JOIN LATERAL (
                SELECT evidence.asset_id COLLATE "C" AS asset_id,
                    min(observation ->> 'asset_type') AS asset_type,
                    left(min(CASE observation ->> 'asset_type'
                        WHEN 'algorithm' THEN concat_ws(' ',
                            observation ->> 'algorithm_id',
                            observation ->> 'parameter_set',
                            (observation ->> 'key_size_bits') || '-bit',
                            '(' || replace(nullif(observation ->> 'purpose', 'unknown'), '_', ' ') || ')'
                        )
                        WHEN 'library' THEN observation ->> 'library_id'
                        WHEN 'tls_protocol' THEN observation ->> 'protocol'
                        WHEN 'certificate' THEN 'Certificate (' || (observation #>> '{certificate,public_key_algorithm}') || ')'
                    END), 128) AS label,
                    count(DISTINCT observation ->> 'path') AS source_count,
                    count(DISTINCT observation ->> 'evidence_hash') AS usage_count,
                    array_agg(DISTINCT observation ->> 'usage_level' ORDER BY observation ->> 'usage_level') AS usage_levels
                FROM quantumguard.scan_evidence AS evidence
                WHERE (evidence.organization_id, evidence.scan_id) = (job.organization_id, job.id)
                    AND stored.scan_id IS NOT NULL
                    AND evidence.asset_id COLLATE "C" > CAST(:position AS text)
                    AND (CAST(:asset_type AS text) IS NULL OR observation ->> 'asset_type' = :asset_type)
                GROUP BY evidence.asset_id COLLATE "C"
                ORDER BY asset_id
                LIMIT :limit
            ) AS page ON true
            WHERE job.organization_id = :organization_id AND job.application_id = :application_id
                AND job.id = :scan_id
            ORDER BY page.asset_id
            """),
            {
                "organization_id": organization_id,
                "application_id": application_id,
                "scan_id": scan_id,
                "asset_type": asset_type,
                "position": position,
                "limit": limit + 1,
            },
        )
        .mappings()
        .all()
    )
    scan_status = require_readable_evidence(rows[0] if rows else None)
    if position is None:
        raise invalid_cursor()
    items = [
        InventoryItem(
            asset_id=row["asset_id"],
            asset_type=row["asset_type"],
            label=row["label"],
            source_count=row["source_count"],
            usage_count=row["usage_count"],
            usage_levels=row["usage_levels"],
        )
        for row in rows[:limit]
        if row["asset_id"] is not None
    ]
    return InventorySlice(rows[0]["snapshot"], scan_status, items, len(rows) > limit)


@router.get(
    "/{application_id}/inventory",
    operation_id="listApplicationInventory",
    summary="Read normalized assets for a selected application scan",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def list_application_inventory(
    application_id: UUID, request: Request, query: Annotated[InventoryQuery, Query()]
) -> InventoryPage:
    """Aggregate retained observations by semantic asset ID and page in ascending order."""
    with scan_access(request) as (session, principal):
        key = (
            f"{API_PREFIX}/applications/{application_id}/inventory"
            f"?scan_id={query.scan_id}&asset_type={query.asset_type or ''}"
        )
        position = (
            decode_text_cursor(query.cursor, principal, key)
            if query.cursor is not None
            else ""
        )
        page = read_inventory(
            session,
            organization_id=principal.organization_id,
            application_id=application_id,
            scan_id=query.scan_id,
            asset_type=query.asset_type,
            limit=query.limit,
            position=position,
        )
        next_cursor = (
            encode_text_cursor(page.items[-1].asset_id, principal, key)
            if page.has_more
            else None
        )
        return InventoryPage(
            scan_id=query.scan_id,
            snapshot=page.snapshot,
            scan_status=page.scan_status,
            items=page.items,
            next_cursor=next_cursor,
        )
