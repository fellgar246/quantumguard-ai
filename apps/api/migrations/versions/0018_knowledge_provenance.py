"""Give the API a restricted projection of active official source metadata."""

from alembic import op

revision = "0018_knowledge_provenance"
down_revision = "0017_knowledge_versions"


def upgrade() -> None:
    op.execute("""
        CREATE VIEW quantumguard.active_knowledge_source_metadata
        WITH (security_barrier = true) AS
        SELECT
            source_id AS id,
            version,
            source_metadata ->> 'title' AS title,
            source_metadata ->> 'publisher' AS publisher,
            source_metadata ->> 'status' AS status,
            source_metadata ->> 'published_on' AS published_on,
            source_metadata ->> 'canonical_url' AS canonical_url,
            ingestion_metadata #>> '{manifest,version}' AS manifest_version,
            activated_at,
            jsonb_build_object(
                'sha256', artifact_sha256,
                'media_type', source_metadata #>> '{artifact,media_type}',
                'byte_size', source_metadata #> '{artifact,byte_size}',
                'retrieved_at', source_metadata #>> '{artifact,retrieved_at}'
            ) AS artifact,
            jsonb_build_object(
                'license_id', source_metadata #>> '{usage,license_id}',
                'terms_url', source_metadata #>> '{usage,terms_url}',
                'local_processing', source_metadata #>> '{usage,local_processing}',
                'redistribution', source_metadata #>> '{usage,redistribution}',
                'conditions', source_metadata #> '{usage,conditions}'
            ) AS usage
        FROM quantumguard.knowledge_source_versions
        WHERE kind = 'official' AND inactive_since IS NULL AND purged_at IS NULL
          AND source_metadata ->> 'status' = 'final'
          AND source_metadata #>> '{usage,local_processing}' = 'allowed'
    """)
    op.execute("""
        REVOKE ALL ON quantumguard.active_knowledge_source_metadata FROM PUBLIC, quantumguard_api
    """)
    op.execute("""
        GRANT SELECT ON quantumguard.active_knowledge_source_metadata TO quantumguard_api
    """)


def downgrade() -> None:
    op.execute("DROP VIEW quantumguard.active_knowledge_source_metadata")
