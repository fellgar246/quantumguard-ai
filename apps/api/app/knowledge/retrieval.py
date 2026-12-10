"""Build, activate and query the workspace index of approved official evidence."""

import json
import logging
from time import perf_counter
from uuid import UUID, uuid4

from fastapi import Request
from pydantic import TypeAdapter
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import AccessError, authorized
from app.database import Database
from app.knowledge.embeddings import MOCK_PROFILE, embed_mock
from app.knowledge.manifest import ManifestError
from app.knowledge.retrieval_contract import (
    RetrievalIndex,
    RetrievalQuery,
    RetrievalResult,
)

RANKING_VERSION = "1.1.0"
RESULT = TypeAdapter[RetrievalResult](RetrievalResult)
logger = logging.getLogger("uvicorn.error.quantumguard.retrieval")

SEARCH = text("""
    SELECT quantumguard.search_knowledge(
        :query, :top_k, CAST(:sources AS jsonb), :effective_on,
        CAST(:profile AS jsonb), :ranking, CAST(:vector AS public.vector)
    )
""")


def search_knowledge(request: Request, query: RetrievalQuery) -> RetrievalResult:
    """Resolve the workspace through the authenticated caller before running SQL."""
    with authorized(request) as (session, _):
        return search_knowledge_in_session(session, query)


def search_knowledge_in_session(
    session: Session, query: RetrievalQuery
) -> RetrievalResult:
    """Search with the B04 authorization context of the current transaction."""
    started = perf_counter()
    embedding = embed_mock(query.query)
    result = session.scalar(
        SEARCH,
        {
            "query": query.query,
            "top_k": query.top_k,
            "sources": json.dumps(
                [item.model_dump(mode="json") for item in query.sources]
            ),
            "effective_on": query.effective_on,
            "profile": MOCK_PROFILE.model_dump_json(),
            "ranking": RANKING_VERSION,
            "vector": json.dumps(embedding.vector) if embedding is not None else None,
        },
    )
    if result is None:
        raise AccessError(401, "session_required", "Sign in to continue.")
    response = RESULT.validate_json(json.dumps(result))
    index = response.index if response.status != "unavailable" else None
    logger.info(
        "knowledge.retrieved duration_ms=%.3f results=%d index_id=%s corpus_sha256=%s",
        (perf_counter() - started) * 1000,
        len(response.citations),
        index.index_id if index else None,
        index.corpus_sha256 if index else None,
    )
    return response


def _lock_corpus(session: Session) -> None:
    # A B17 purge must finish before the build reads text, or remove the committed derived entries.
    session.execute(
        text("""
        LOCK TABLE quantumguard.knowledge_source_versions, quantumguard.knowledge_chunks
        IN SHARE MODE
    """)
    )


def _corpus(session: Session) -> str:
    digest: str = session.execute(
        text("SELECT quantumguard.knowledge_corpus_sha256()")
    ).scalar_one()
    return digest


def build_index(database: Database, organization_id: UUID) -> RetrievalIndex:
    """Commit a complete candidate generation without altering the active pointer."""
    with database.transaction() as session:
        _lock_corpus(session)
        if (
            session.scalar(
                text(
                    "SELECT id FROM quantumguard.organizations WHERE id = :organization_id"
                ),
                {"organization_id": organization_id},
            )
            is None
        ):
            raise ManifestError("The workspace does not exist.")
        index = RetrievalIndex(
            index_id=uuid4(),
            corpus_sha256=_corpus(session),
            ranking_version=RANKING_VERSION,
            embedding=MOCK_PROFILE,
        )
        session.execute(
            text("""
                INSERT INTO quantumguard.knowledge_retrieval_indexes
                    (id, organization_id, corpus_sha256, ranking_version, embedding_profile, dimensions)
                VALUES (:id, :organization_id, :corpus, :ranking, CAST(:profile AS jsonb), :dimensions)
            """),
            {
                "id": index.index_id,
                "organization_id": organization_id,
                "corpus": index.corpus_sha256,
                "ranking": index.ranking_version,
                "profile": index.embedding.model_dump_json(),
                "dimensions": index.embedding.dimensions,
            },
        )
        statement = text(
            "SELECT id, chunk_text FROM quantumguard.knowledge_retrieval_documents"
        )
        with session.execute(statement.execution_options(yield_per=256)) as documents:
            for batch in documents.partitions(256):
                entries = []
                for document in batch:
                    embedding = embed_mock(document.chunk_text)
                    entries.append(
                        {
                            "index_id": index.index_id,
                            "chunk_id": document.id,
                            "profile_dimensions": index.embedding.dimensions,
                            "chunk_text": document.chunk_text,
                            "vector": json.dumps(embedding.vector)
                            if embedding is not None
                            else None,
                        }
                    )
                session.execute(
                    text("""
                        INSERT INTO quantumguard.knowledge_retrieval_entries
                            (index_id, chunk_id, dimensions, document, embedding)
                        VALUES (:index_id, :chunk_id, :profile_dimensions,
                                to_tsvector('simple', :chunk_text), CAST(:vector AS public.vector))
                    """),
                    entries,
                )
        return index


def activate_index(database: Database, organization_id: UUID, index_id: UUID) -> bool:
    """Validate the generation against B17 and swap the workspace pointer in one transaction."""
    params = {"organization_id": organization_id, "index_id": index_id}
    with database.transaction() as session:
        _lock_corpus(session)
        session.execute(
            text("""
                SELECT id FROM quantumguard.organizations
                WHERE id = :organization_id FOR NO KEY UPDATE
            """),
            params,
        )
        candidate = (
            session.execute(
                text("""
                SELECT id AS index_id, corpus_sha256, ranking_version, embedding_profile AS embedding
                FROM quantumguard.knowledge_retrieval_indexes
                WHERE (organization_id, id) = (:organization_id, :index_id)
            """),
                params,
            )
            .mappings()
            .one_or_none()
        )
        if candidate is None:
            raise ManifestError("The index is unavailable for this workspace.")
        index = RetrievalIndex.model_validate(dict(candidate))
        if not index.matches(
            corpus_sha256=_corpus(session),
            embedding=MOCK_PROFILE,
            ranking_version=RANKING_VERSION,
        ):
            raise ManifestError(
                "The index is incompatible with the current corpus or profile."
            )
        complete = session.scalar(
            text("""
                WITH indexed AS (
                    SELECT chunk_id FROM quantumguard.knowledge_retrieval_entries WHERE index_id = :index_id
                )
                SELECT NOT EXISTS (
                    SELECT FROM indexed FULL JOIN quantumguard.knowledge_retrieval_documents AS d
                      ON indexed.chunk_id = d.id
                    WHERE indexed.chunk_id IS NULL OR d.id IS NULL
                ) AND (
                    SELECT COALESCE(sum(chunk_count), 0) FROM quantumguard.knowledge_retrieval_sources
                ) = (SELECT count(*) FROM indexed)
            """),
            params,
        )
        if not complete:
            raise ManifestError("The index does not cover the complete active corpus.")
        changed = session.scalar(
            text("""
                INSERT INTO quantumguard.knowledge_retrieval_active AS current (organization_id, index_id)
                VALUES (:organization_id, :index_id)
                ON CONFLICT (organization_id) DO UPDATE SET index_id = EXCLUDED.index_id
                WHERE current.index_id <> EXCLUDED.index_id
                RETURNING index_id
            """),
            params,
        )
        return changed is not None
