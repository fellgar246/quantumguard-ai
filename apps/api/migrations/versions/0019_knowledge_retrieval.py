"""Store and search workspace-scoped generations of the official corpus."""

from alembic import op

revision = "0019_knowledge_retrieval"
down_revision = "0018_knowledge_provenance"


def upgrade() -> None:
    op.execute("""
        CREATE VIEW quantumguard.knowledge_retrieval_sources AS
        SELECT v.kind, v.source_id, v.version, v.artifact_sha256, v.ingestion_sha256,
               v.chunk_count, m.canonical_url, CAST(m.published_on AS date) AS published_on
        FROM quantumguard.active_knowledge_source_metadata AS m
        JOIN quantumguard.knowledge_source_versions AS v
          ON (v.kind, v.source_id, v.version) = ('official', m.id, m.version)
        WHERE CAST(m.published_on AS date) <= (statement_timestamp() AT TIME ZONE 'UTC')::date;

        CREATE VIEW quantumguard.knowledge_retrieval_documents AS
        SELECT c.id, s.source_id, s.version, s.canonical_url, s.artifact_sha256,
               s.published_on, c.text_sha256, c.location, c.start_offset, c.end_offset,
               c.chunk_text
        FROM quantumguard.knowledge_retrieval_sources AS s
        JOIN quantumguard.knowledge_chunks AS c USING (kind, source_id, version)
        WHERE c.chunk_text IS NOT NULL;

        CREATE FUNCTION quantumguard.knowledge_corpus_sha256() RETURNS text
        LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
            SELECT 'sha256:' || encode(sha256(convert_to(
                '[' || COALESCE(string_agg(
                    format('[%s,%s,%s,%s]', to_json(source_id), to_json(version),
                           to_json(artifact_sha256), to_json(ingestion_sha256)),
                    ',' ORDER BY source_id COLLATE "C"), '') || ']', 'UTF8')), 'hex')
            FROM quantumguard.knowledge_retrieval_sources
        $$;

        CREATE TABLE quantumguard.knowledge_retrieval_indexes (
            id uuid PRIMARY KEY,
            organization_id uuid NOT NULL REFERENCES quantumguard.organizations ON DELETE CASCADE,
            corpus_sha256 text NOT NULL CHECK (corpus_sha256 ~ '^sha256:[0-9a-f]{64}$'),
            ranking_version text NOT NULL,
            embedding_profile jsonb NOT NULL,
            dimensions integer NOT NULL CHECK (dimensions BETWEEN 1 AND 2000),
            CHECK ((embedding_profile -> 'dimensions') IS NOT DISTINCT FROM to_jsonb(dimensions)),
            UNIQUE (organization_id, id),
            UNIQUE (id, dimensions)
        );

        CREATE TABLE quantumguard.knowledge_retrieval_entries (
            index_id uuid NOT NULL,
            chunk_id text NOT NULL REFERENCES quantumguard.knowledge_chunks (id),
            dimensions integer NOT NULL,
            document tsvector NOT NULL,
            embedding public.vector,
            CHECK (embedding IS NULL OR (
                public.vector_dims(embedding) = dimensions AND public.vector_norm(embedding) > 0
            )),
            PRIMARY KEY (index_id, chunk_id),
            FOREIGN KEY (index_id, dimensions)
                REFERENCES quantumguard.knowledge_retrieval_indexes (id, dimensions) ON DELETE CASCADE
        );
        CREATE INDEX knowledge_retrieval_fts ON quantumguard.knowledge_retrieval_entries USING gin (document);
        CREATE INDEX knowledge_retrieval_chunk ON quantumguard.knowledge_retrieval_entries (chunk_id);

        CREATE TABLE quantumguard.knowledge_retrieval_active (
            organization_id uuid PRIMARY KEY,
            index_id uuid NOT NULL,
            FOREIGN KEY (organization_id, index_id)
                REFERENCES quantumguard.knowledge_retrieval_indexes (organization_id, id) ON DELETE CASCADE
        );

        CREATE FUNCTION quantumguard.clear_knowledge_retrieval_entry() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
            DELETE FROM quantumguard.knowledge_retrieval_entries WHERE chunk_id = NEW.id;
            RETURN NEW;
        END
        $$;
        CREATE TRIGGER purge_knowledge_retrieval_entries
        AFTER UPDATE OF chunk_text ON quantumguard.knowledge_chunks
        FOR EACH ROW WHEN (OLD.chunk_text IS NOT NULL AND NEW.chunk_text IS NULL)
        EXECUTE FUNCTION quantumguard.clear_knowledge_retrieval_entry();

        REVOKE ALL ON quantumguard.knowledge_retrieval_sources, quantumguard.knowledge_retrieval_documents,
            quantumguard.knowledge_retrieval_indexes, quantumguard.knowledge_retrieval_entries,
            quantumguard.knowledge_retrieval_active FROM PUBLIC, quantumguard_api;
        REVOKE ALL ON FUNCTION quantumguard.knowledge_corpus_sha256(),
            quantumguard.clear_knowledge_retrieval_entry() FROM PUBLIC, quantumguard_api;
    """)
    op.execute("""
        CREATE FUNCTION quantumguard.search_knowledge(
            search_text text, result_limit integer, source_filters jsonb, effective_on date,
            query_profile jsonb, query_ranking text, query_vector public.vector
        ) RETURNS jsonb
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            WITH scope AS (
                SELECT s.organization_id
                FROM quantumguard.sessions AS s
                JOIN quantumguard.memberships AS m USING (organization_id, user_id)
                WHERE s.token_digest = current_setting('qg.token', true)
                  AND s.user_id = NULLIF(current_setting('qg.user', true), '')::uuid
                  AND s.organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid
                  AND s.revoked_at IS NULL AND m.active
                  AND s.expires_at > statement_timestamp() AND s.idle_until > statement_timestamp()
                  AND length(search_text) BETWEEN 1 AND 1000
                  AND result_limit BETWEEN 1 AND 20
                  AND jsonb_array_length(source_filters) BETWEEN 0 AND 16
            ),
            state AS MATERIALIZED (
                SELECT i.*, CASE
                    WHEN i.id IS NULL THEN 'index_unavailable'
                    WHEN i.corpus_sha256 <> quantumguard.knowledge_corpus_sha256()
                      OR i.embedding_profile IS DISTINCT FROM query_profile
                      OR i.ranking_version IS DISTINCT FROM query_ranking
                      OR (query_vector IS NOT NULL AND (
                          public.vector_dims(query_vector) <> i.dimensions
                          OR public.vector_norm(query_vector) <= 0
                      )) THEN 'index_incompatible'
                    ELSE NULL
                END AS reason
                FROM scope
                LEFT JOIN quantumguard.knowledge_retrieval_active AS a USING (organization_id)
                LEFT JOIN quantumguard.knowledge_retrieval_indexes AS i
                  ON (i.organization_id, i.id) = (scope.organization_id, a.index_id)
            ),
            query_terms AS MATERIALIZED (
                SELECT array_agg(term) AS significant
                FROM unnest(tsvector_to_array(to_tsvector('simple', search_text))) AS term
                WHERE cardinality(ts_lexize('english_stem', term)) > 0
            ),
            eligible AS NOT MATERIALIZED (
                SELECT d.*, e.document, e.embedding
                FROM state
                JOIN quantumguard.knowledge_retrieval_entries AS e ON e.index_id = state.id
                JOIN quantumguard.knowledge_retrieval_documents AS d ON d.id = e.chunk_id
                WHERE state.reason IS NULL
                  AND (effective_on IS NULL OR d.published_on <= effective_on)
                  AND (source_filters = '[]'::jsonb OR EXISTS (
                      SELECT FROM jsonb_to_recordset(source_filters) AS f(source_id text, version text)
                      WHERE f.source_id = d.source_id AND (f.version IS NULL OR f.version = d.version)
                  ))
            ),
            lexical AS (
                SELECT id, ts_rank_cd(document, plainto_tsquery('simple', search_text)) AS score
                FROM eligible CROSS JOIN query_terms
                WHERE document @@ plainto_tsquery('simple', search_text)
                  AND query_terms.significant IS NOT NULL
                ORDER BY score DESC, id COLLATE "C"
                LIMIT (5 * result_limit)
            ),
            distances AS NOT MATERIALIZED (
                SELECT id, CASE WHEN public.vector_dims(embedding) = public.vector_dims(query_vector)
                    THEN embedding OPERATOR(public.<=>) query_vector END AS distance
                FROM eligible CROSS JOIN query_terms
                WHERE query_vector IS NOT NULL AND embedding IS NOT NULL
                  AND tsvector_to_array(document) && query_terms.significant
            ),
            semantic AS (
                SELECT id, distance FROM distances WHERE distance < 1
                ORDER BY distance, id COLLATE "C"
                LIMIT (5 * result_limit)
            ),
            ranks AS (
                SELECT id, row_number() OVER (ORDER BY score DESC, id COLLATE "C") AS rank FROM lexical
                UNION ALL
                SELECT id, row_number() OVER (ORDER BY distance, id COLLATE "C") AS rank FROM semantic
            ),
            hits AS (
                SELECT id, sum(1.0 / (60 + rank)) AS score
                FROM ranks GROUP BY id
                ORDER BY score DESC, id COLLATE "C"
                LIMIT result_limit
            ),
            citations AS (
                SELECT COALESCE(jsonb_agg(jsonb_build_object(
                    'source_id', d.source_id, 'source_version', d.version,
                    'canonical_url', d.canonical_url, 'artifact_sha256', d.artifact_sha256,
                    'chunk_id', d.id, 'text_sha256', d.text_sha256, 'location', d.location,
                    'start', d.start_offset, 'end', d.end_offset
                ) ORDER BY hits.score DESC, hits.id COLLATE "C"), '[]'::jsonb) AS items
                FROM hits JOIN quantumguard.knowledge_retrieval_documents AS d USING (id)
            )
            SELECT CASE WHEN state.reason IS NULL THEN jsonb_build_object(
                'schema_version', '1.0',
                'status', CASE WHEN items = '[]'::jsonb THEN 'no_evidence' ELSE 'matched' END,
                'index', jsonb_build_object('index_id', state.id, 'corpus_sha256', state.corpus_sha256,
                    'ranking_version', state.ranking_version, 'embedding', state.embedding_profile),
                'citations', items)
            ELSE jsonb_build_object('schema_version', '1.0', 'status', 'unavailable',
                'reason', state.reason, 'citations', '[]'::jsonb)
            END
            FROM state CROSS JOIN citations
        $$;
        REVOKE ALL ON FUNCTION quantumguard.search_knowledge(text, integer, jsonb, date, jsonb, text, public.vector)
            FROM PUBLIC, quantumguard_api;
        GRANT EXECUTE ON FUNCTION quantumguard.search_knowledge(text, integer, jsonb, date, jsonb, text, public.vector)
            TO quantumguard_api;
    """)


def downgrade() -> None:
    op.execute("""
        DROP FUNCTION quantumguard.search_knowledge(text, integer, jsonb, date, jsonb, text, public.vector);
        DROP TRIGGER purge_knowledge_retrieval_entries ON quantumguard.knowledge_chunks;
        DROP FUNCTION quantumguard.clear_knowledge_retrieval_entry();
        DROP TABLE quantumguard.knowledge_retrieval_active, quantumguard.knowledge_retrieval_entries,
            quantumguard.knowledge_retrieval_indexes;
        DROP FUNCTION quantumguard.knowledge_corpus_sha256();
        DROP VIEW quantumguard.knowledge_retrieval_documents, quantumguard.knowledge_retrieval_sources;
    """)
