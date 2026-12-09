"""List the approved corpus provenance visible to active workspace members."""

from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request
from pydantic import ConfigDict, Field
from sqlalchemy import text

from app.access import authorized
from app.assets import Page
from app.auth import Command
from app.contracts import (
    API_PREFIX,
    CursorQuery,
    decode_text_cursor,
    encode_text_cursor,
    invalid_cursor,
)
from app.knowledge.manifest import (
    HttpsURL,
    LicenseID,
    ManifestVersion,
    SourceID,
    Text,
    UtcTimestamp,
)
from app.scanner_contract import Digest
from app.scans import SESSION_SECURITY, WORKSPACE_HEADER, UtcTime

router = APIRouter(prefix=f"{API_PREFIX}/knowledge", tags=["Knowledge"])


class KnowledgeSourcesQuery(CursorQuery):
    model_config = ConfigDict(extra="forbid")


class KnowledgeArtifactMetadata(Command):
    sha256: Digest
    media_type: str
    byte_size: Annotated[int, Field(gt=0)]
    retrieved_at: UtcTimestamp


class KnowledgeUsageMetadata(Command):
    license_id: LicenseID
    terms_url: HttpsURL
    local_processing: Literal["allowed"]
    redistribution: Literal["metadata_only", "with_notices", "denied", "unknown"]
    conditions: list[Text]


class KnowledgeSourceMetadata(Command):
    id: SourceID
    version: str
    title: Text
    publisher: Text
    status: Literal["final"]
    published_on: date
    canonical_url: HttpsURL
    manifest_version: ManifestVersion
    activated_at: UtcTime
    artifact: KnowledgeArtifactMetadata
    usage: KnowledgeUsageMetadata


@router.get(
    "/sources",
    operation_id="listKnowledgeSources",
    summary="List active official knowledge source versions",
    description=(
        "Requires a session for an active member of the selected workspace. "
        "Returns the shared official corpus provenance, ordered by source ID. "
        "The manifest version refers to registration, and the artifact SHA-256 "
        "identifies the exact original bytes."
    ),
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def list_knowledge_sources(
    request: Request, query: Annotated[KnowledgeSourcesQuery, Query()]
) -> Page[KnowledgeSourceMetadata]:
    key = "knowledge/sources"
    with authorized(request) as (session, principal):
        position = (
            decode_text_cursor(query.cursor, principal, key)
            if query.cursor is not None
            else ""
        )
        if position is None:
            raise invalid_cursor()
        rows = (
            session.execute(
                text("""
                SELECT id, version, title, publisher, status, published_on,
                       canonical_url, manifest_version, activated_at, artifact, usage
                FROM quantumguard.active_knowledge_source_metadata
                WHERE id COLLATE "C" > :position
                ORDER BY id COLLATE "C" LIMIT :limit
            """),
                {"position": position, "limit": query.limit + 1},
            )
            .mappings()
            .all()
        )
        items = [
            KnowledgeSourceMetadata.model_validate(row) for row in rows[: query.limit]
        ]
        return Page(
            items=items,
            next_cursor=encode_text_cursor(items[-1].id, principal, key)
            if len(rows) > query.limit
            else None,
        )
