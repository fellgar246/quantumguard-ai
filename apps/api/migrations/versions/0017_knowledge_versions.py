"""Persist operator-managed knowledge versions and retain citation markers."""

from alembic import op

revision = "0017_knowledge_versions"
down_revision = "0016_readiness_history"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE quantumguard.knowledge_sources (
            kind text NOT NULL CHECK (kind IN ('official', 'fixture')),
            source_id text NOT NULL CHECK (source_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(source_id) <= 80),
            PRIMARY KEY (kind, source_id)
        )
    """)
    op.execute("""
        CREATE TABLE quantumguard.knowledge_source_versions (
            kind text NOT NULL,
            source_id text NOT NULL,
            version text NOT NULL CHECK (length(version) BETWEEN 1 AND 80),
            artifact_sha256 text NOT NULL CHECK (artifact_sha256 ~ '^sha256:[a-f0-9]{64}$'),
            ingestion_sha256 text NOT NULL CHECK (ingestion_sha256 ~ '^sha256:[a-f0-9]{64}$'),
            source_metadata jsonb NOT NULL CHECK (
                jsonb_typeof(source_metadata) = 'object'
                AND (source_metadata ->> 'id') IS NOT DISTINCT FROM source_id
                AND (source_metadata ->> 'version') IS NOT DISTINCT FROM version
                AND (source_metadata #>> '{artifact,sha256}') IS NOT DISTINCT FROM artifact_sha256
            ),
            ingestion_metadata jsonb NOT NULL CHECK (jsonb_typeof(ingestion_metadata) = 'object'),
            chunk_count integer NOT NULL CHECK (chunk_count BETWEEN 1 AND 4096),
            retention_days integer NOT NULL CHECK (retention_days BETWEEN 0 AND 32767),
            registered_at timestamptz NOT NULL,
            inactive_since timestamptz,
            activated_at timestamptz,
            purged_at timestamptz,
            PRIMARY KEY (kind, source_id, version),
            FOREIGN KEY (kind, source_id) REFERENCES quantumguard.knowledge_sources (kind, source_id),
            CHECK (inactive_since IS NOT NULL OR (activated_at IS NOT NULL AND purged_at IS NULL))
        )
    """)
    op.execute("""
        CREATE UNIQUE INDEX knowledge_one_active_version
        ON quantumguard.knowledge_source_versions (kind, source_id) WHERE inactive_since IS NULL
    """)
    op.execute("""
        CREATE TABLE quantumguard.knowledge_chunks (
            id text PRIMARY KEY CHECK (id ~ '^sha256:[a-f0-9]{64}$'),
            kind text NOT NULL,
            source_id text NOT NULL,
            version text NOT NULL,
            ordinal integer NOT NULL CHECK (ordinal BETWEEN 1 AND 4096),
            location jsonb NOT NULL CHECK (
                jsonb_typeof(location) = 'object'
                AND COALESCE(location ->> 'kind' IN ('text', 'pdf_page', 'json_pointer'), false)
            ),
            start_offset integer NOT NULL CHECK (start_offset >= 0),
            end_offset integer NOT NULL CHECK (end_offset > start_offset AND end_offset - start_offset <= 1200),
            text_sha256 text NOT NULL CHECK (text_sha256 ~ '^sha256:[a-f0-9]{64}$'),
            chunk_text text CHECK (
                chunk_text IS NULL OR (
                    length(chunk_text) = end_offset - start_offset
                    AND 'sha256:' || encode(sha256(convert_to(chunk_text, 'UTF8')), 'hex') = text_sha256
                )
            ),
            UNIQUE (kind, source_id, version, ordinal),
            FOREIGN KEY (kind, source_id, version)
                REFERENCES quantumguard.knowledge_source_versions (kind, source_id, version)
        )
    """)
    op.execute("""
        REVOKE ALL ON quantumguard.knowledge_sources, quantumguard.knowledge_source_versions,
            quantumguard.knowledge_chunks FROM PUBLIC, quantumguard_api
    """)


def downgrade() -> None:
    op.execute("""
        DROP TABLE quantumguard.knowledge_chunks, quantumguard.knowledge_source_versions,
            quantumguard.knowledge_sources
    """)
