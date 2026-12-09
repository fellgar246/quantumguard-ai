"""Persist approved source versions and manage their local corpus lifecycle."""

from datetime import datetime
from pathlib import Path
from typing import TypedDict

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import Database
from app.evidence_retention import MAX_RETENTION_DAYS, PURGE_BATCH_SIZE
from app.knowledge.ingest import canonical_json, ingest_snapshot, text_digest
from app.knowledge.manifest import ManifestError, SourceKind, SourceManifest

DEFAULT_RETENTION_DAYS = 30


class SourceKey(TypedDict):
    kind: SourceKind
    source_id: str


class Registration(TypedDict):
    created: bool
    artifact_sha256: str
    chunk_count: int


class PurgeResult(TypedDict):
    versions: int
    chunks: int


def _lock_source(session: Session, key: SourceKey) -> bool:
    """Serialize all writes to one source before reading its lifecycle."""
    return (
        session.scalar(
            text("""
            SELECT source_id FROM quantumguard.knowledge_sources
            WHERE kind = :kind AND source_id = :source_id FOR UPDATE
        """),
            key,
        )
        is not None
    )


def register_source(
    database: Database,
    manifest: SourceManifest,
    source_id: str,
    version: str,
    snapshot: Path,
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
) -> Registration:
    """Generate chunks from verified bytes and publish an immutable version."""
    if not 0 <= retention_days <= MAX_RETENTION_DAYS:
        raise ManifestError(
            f"Retention days must be between 0 and {MAX_RETENTION_DAYS}."
        )
    result = ingest_snapshot(manifest, source_id, version, snapshot)
    source = manifest.approved_source(source_id, version)
    chunks = result["chunks"]
    provenance = {
        "schema_version": result["schema_version"],
        "pipeline_version": result["pipeline_version"],
        "parser": result["parser"],
        "coverage": result["coverage"],
    }
    # A new manifest release can carry the same source pin and extraction.
    digest = text_digest(
        canonical_json({**provenance, "source": result["source"], "chunks": chunks})
    )
    key: SourceKey = {"kind": manifest.kind, "source_id": source_id}
    params = {
        **key,
        "version": version,
        "artifact_sha256": source.artifact.sha256,
        "ingestion_sha256": digest,
        "chunk_count": len(chunks),
    }
    with database.transaction() as session:
        session.execute(
            text("""
                INSERT INTO quantumguard.knowledge_sources (kind, source_id)
                VALUES (:kind, :source_id) ON CONFLICT DO NOTHING
            """),
            key,
        )
        _lock_source(session, key)
        existing = session.scalar(
            text("""
                SELECT ingestion_sha256 FROM quantumguard.knowledge_source_versions
                WHERE kind = :kind AND source_id = :source_id AND version = :version
            """),
            params,
        )
        if existing is not None:
            if existing != digest:
                raise ManifestError(
                    "This source version is already pinned to a different ingestion."
                )
            return {
                "created": False,
                "artifact_sha256": source.artifact.sha256,
                "chunk_count": len(chunks),
            }

        session.execute(
            text("""
                INSERT INTO quantumguard.knowledge_source_versions
                    (kind, source_id, version, artifact_sha256, ingestion_sha256,
                     source_metadata, ingestion_metadata, chunk_count, retention_days,
                     registered_at, inactive_since)
                VALUES (:kind, :source_id, :version, :artifact_sha256, :ingestion_sha256,
                        CAST(:source AS jsonb), CAST(:ingestion AS jsonb), :chunk_count,
                        :retention_days, statement_timestamp(), statement_timestamp())
            """),
            params
            | {
                "source": canonical_json(result["source"]),
                "ingestion": canonical_json(
                    provenance | {"manifest": result["manifest"]}
                ),
                "retention_days": retention_days,
            },
        )
        session.execute(
            text("""
                INSERT INTO quantumguard.knowledge_chunks
                    (id, kind, source_id, version, ordinal, location,
                     start_offset, end_offset, text_sha256, chunk_text)
                VALUES (:id, :kind, :source_id, :version, :ordinal, CAST(:location AS jsonb),
                        :start, :end, :text_sha256, :text)
            """),
            [
                {
                    **key,
                    **chunk,
                    "version": version,
                    "ordinal": ordinal,
                    "location": canonical_json(chunk["location"]),
                }
                for ordinal, chunk in enumerate(chunks, 1)
            ],
        )
    return {
        "created": True,
        "artifact_sha256": source.artifact.sha256,
        "chunk_count": len(chunks),
    }


def _mark_inactive(session: Session, key: SourceKey, now: datetime) -> bool:
    return (
        session.scalar(
            text("""
            UPDATE quantumguard.knowledge_source_versions
            SET inactive_since = :now
            WHERE kind = :kind AND source_id = :source_id AND inactive_since IS NULL
            RETURNING version
        """),
            {**key, "now": now},
        )
        is not None
    )


def activate_source(
    database: Database, manifest: SourceManifest, source_id: str, version: str
) -> bool:
    """Select an approved, complete, retained version without partial switches."""
    source = manifest.approved_source(source_id, version)
    if source.status != "final":
        raise ManifestError("Activation requires a final source version.")
    key: SourceKey = {"kind": manifest.kind, "source_id": source_id}
    params = {**key, "version": version}
    with database.transaction() as session:
        if not _lock_source(session, key):
            raise ManifestError("The approved source version has not been registered.")
        now: datetime = session.execute(text("SELECT clock_timestamp()")).scalar_one()
        if source.published_on > now.date():
            raise ManifestError("The source publication date has not arrived.")
        selected = (
            session.execute(
                text("""
                SELECT source_metadata, chunk_count, inactive_since,
                       purged_at IS NOT NULL OR COALESCE(
                           inactive_since + make_interval(days => retention_days) <= :now, false
                       ) AS expired,
                       (SELECT count(*) FROM quantumguard.knowledge_chunks AS chunk
                        WHERE (chunk.kind, chunk.source_id, chunk.version) =
                              (candidate.kind, candidate.source_id, candidate.version)
                          AND chunk.chunk_text IS NOT NULL) AS retained_chunks
                FROM quantumguard.knowledge_source_versions AS candidate
                WHERE kind = :kind AND source_id = :source_id AND version = :version
            """),
                params | {"now": now},
            )
            .mappings()
            .one_or_none()
        )
        if selected is None:
            raise ManifestError("The approved source version has not been registered.")
        if selected["source_metadata"] != source.model_dump(mode="json"):
            raise ManifestError(
                "The approved manifest does not match the stored source version."
            )
        if selected["expired"]:
            raise ManifestError("The source version is past its retention deadline.")
        if selected["retained_chunks"] != selected["chunk_count"]:
            raise ManifestError("The source version has incomplete chunks.")
        if selected["inactive_since"] is None:
            return False

        _mark_inactive(session, key, now)
        session.execute(
            text("""
                UPDATE quantumguard.knowledge_source_versions
                SET inactive_since = NULL, activated_at = :now
                WHERE kind = :kind AND source_id = :source_id AND version = :version
            """),
            params | {"now": now},
        )
        return True


def deactivate_source(database: Database, kind: SourceKind, source_id: str) -> bool:
    key: SourceKey = {"kind": kind, "source_id": source_id}
    with database.transaction() as session:
        if not _lock_source(session, key):
            return False
        now: datetime = session.execute(text("SELECT clock_timestamp()")).scalar_one()
        return _mark_inactive(session, key, now)


PURGE_EXPIRED = text("""
    WITH due AS (
        SELECT version FROM quantumguard.knowledge_source_versions
        WHERE kind = :kind AND source_id = :source_id AND purged_at IS NULL
          AND inactive_since + make_interval(days => retention_days) <= :cutoff
        ORDER BY inactive_since + make_interval(days => retention_days), version
        LIMIT :batch_size
    ), redacted AS (
        UPDATE quantumguard.knowledge_chunks AS chunk SET chunk_text = NULL
        FROM due WHERE chunk.kind = :kind AND chunk.source_id = :source_id
            AND chunk.version = due.version AND chunk.chunk_text IS NOT NULL
        RETURNING 1
    ), purged AS (
        UPDATE quantumguard.knowledge_source_versions AS source SET purged_at = :cutoff
        FROM due WHERE source.kind = :kind AND source.source_id = :source_id
            AND source.version = due.version
        RETURNING 1
    )
    SELECT (SELECT count(*) FROM purged) AS versions,
           (SELECT count(*) FROM redacted) AS chunks
""")


def purge_expired_sources(
    database: Database, kind: SourceKind, source_id: str
) -> PurgeResult:
    """Purge inactive text in batches while preserving provenance and citations."""
    key: SourceKey = {"kind": kind, "source_id": source_id}
    result: PurgeResult = {"versions": 0, "chunks": 0}
    with database.transaction() as session:
        cutoff = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    while True:
        with database.transaction() as session:
            if not _lock_source(session, key):
                return result
            batch = session.execute(
                PURGE_EXPIRED, {**key, "cutoff": cutoff, "batch_size": PURGE_BATCH_SIZE}
            ).one()
            if not batch.versions:
                return result
            result["versions"] += batch.versions
            result["chunks"] += batch.chunks
