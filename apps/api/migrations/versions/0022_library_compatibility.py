"""Store operator-reviewed library compatibility revisions for each workspace."""

from alembic import op

revision = "0022_library_compatibility"
down_revision = "0021_agent_checkpoints"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE quantumguard.library_compatibility_matrices (
            organization_id uuid NOT NULL REFERENCES quantumguard.organizations (id) ON DELETE CASCADE,
            version text NOT NULL CHECK (
                length(version) <= 32 AND version ~ '^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$'
            ),
            document jsonb NOT NULL CHECK (
                jsonb_typeof(document) = 'object'
                AND (document ->> 'schema_version') IS NOT DISTINCT FROM '1.0'
                AND (document ->> 'version') IS NOT DISTINCT FROM version
                AND jsonb_typeof(document -> 'entries') IS NOT DISTINCT FROM 'array'
                AND jsonb_array_length(document -> 'entries') BETWEEN 1 AND 512
                AND octet_length(document::text) <= 262144
            ),
            PRIMARY KEY (organization_id, version)
        );

        CREATE TABLE quantumguard.library_compatibility_active (
            organization_id uuid PRIMARY KEY,
            version text NOT NULL,
            FOREIGN KEY (organization_id, version)
                REFERENCES quantumguard.library_compatibility_matrices (organization_id, version) ON DELETE CASCADE
        );
        REVOKE ALL ON quantumguard.library_compatibility_matrices, quantumguard.library_compatibility_active
            FROM PUBLIC, quantumguard_api;

        CREATE FUNCTION quantumguard.read_library_compatibility(
            requested_library text, requested_version text, requested_algorithm text,
            requested_purpose text, query_profile jsonb, query_ranking text
        ) RETURNS jsonb
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            WITH scope AS (
                SELECT s.organization_id
                FROM quantumguard.sessions AS s
                JOIN quantumguard.memberships AS m USING (organization_id, user_id)
                WHERE s.token_digest = current_setting('qg.token', true)
                  AND s.user_id = NULLIF(current_setting('qg.user', true), '')::uuid
                  AND s.organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid
                  AND s.revoked_at IS NULL AND m.active AND m.role IN ('admin', 'analyst')
                  AND s.expires_at > statement_timestamp() AND s.idle_until > statement_timestamp()
            ),
            candidates AS (
                SELECT jsonb_build_object('matrix_version', matrix.version,
                    'disposition', entry.disposition, 'citation_id', document.id) AS evidence
                FROM scope
                JOIN quantumguard.library_compatibility_active AS active USING (organization_id)
                JOIN quantumguard.library_compatibility_matrices AS matrix USING (organization_id, version)
                JOIN quantumguard.knowledge_retrieval_active AS pointer USING (organization_id)
                JOIN quantumguard.knowledge_retrieval_indexes AS idx
                  ON (idx.organization_id, idx.id) = (scope.organization_id, pointer.index_id)
                CROSS JOIN LATERAL jsonb_to_recordset(matrix.document -> 'entries')
                    AS entry(library_id text, library_version text, algorithm_id text,
                             purpose text, disposition text, citation_id text)
                JOIN quantumguard.knowledge_retrieval_entries AS indexed
                  ON (indexed.index_id, indexed.chunk_id) = (idx.id, entry.citation_id)
                JOIN quantumguard.knowledge_retrieval_documents AS document ON document.id = indexed.chunk_id
                WHERE (entry.library_id, entry.library_version, entry.algorithm_id, entry.purpose)
                    = (requested_library, requested_version, requested_algorithm, requested_purpose)
                  AND entry.disposition IN ('supported', 'unsupported')
                  AND idx.corpus_sha256 = quantumguard.knowledge_corpus_sha256()
                  AND idx.embedding_profile = query_profile AND idx.ranking_version = query_ranking
            )
            SELECT evidence FROM candidates WHERE (SELECT count(*) FROM candidates) = 1
        $$;
        REVOKE ALL ON FUNCTION quantumguard.read_library_compatibility(text, text, text, text, jsonb, text)
            FROM PUBLIC, quantumguard_api;
        GRANT EXECUTE ON FUNCTION quantumguard.read_library_compatibility(text, text, text, text, jsonb, text)
            TO quantumguard_api;
    """)


def downgrade() -> None:
    op.execute("""
        DROP FUNCTION quantumguard.read_library_compatibility(text, text, text, text, jsonb, text);
        DROP TABLE quantumguard.library_compatibility_active, quantumguard.library_compatibility_matrices;
    """)
