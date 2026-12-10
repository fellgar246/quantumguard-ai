"""Persist canonical migration revisions and append-only validation results."""

from alembic import op

revision = "0023_migration_plans"
down_revision = "0022_library_compatibility"


def upgrade() -> None:
    op.execute("""
        ALTER TABLE quantumguard.agent_runs ADD CONSTRAINT agent_run_application
            UNIQUE (organization_id, id, application_id);

        CREATE TABLE quantumguard.migration_plan_revisions (
            organization_id uuid NOT NULL,
            plan_id uuid NOT NULL,
            revision integer NOT NULL CHECK (revision > 0),
            parent_revision integer GENERATED ALWAYS AS (NULLIF(revision - 1, 0)) STORED,
            application_id uuid NOT NULL,
            source_run_id uuid NOT NULL,
            repository_id uuid,
            snapshot text NOT NULL CHECK (snapshot ~ '^(commit:[a-f0-9]{40}|sha256:[a-f0-9]{64})$'),
            content bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 8388608),
            plan_hash text NOT NULL CHECK (plan_hash = 'sha256:' || encode(sha256(content), 'hex')),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (organization_id, plan_id, revision),
            UNIQUE (organization_id, plan_id, revision, application_id, source_run_id),
            UNIQUE (organization_id, plan_id, revision, source_run_id, plan_hash),
            FOREIGN KEY (organization_id, source_run_id, application_id)
                REFERENCES quantumguard.agent_runs (organization_id, id, application_id),
            FOREIGN KEY (organization_id, application_id, repository_id)
                REFERENCES quantumguard.repositories (organization_id, application_id, id),
            FOREIGN KEY (organization_id, plan_id, parent_revision, application_id, source_run_id)
                REFERENCES quantumguard.migration_plan_revisions
                    (organization_id, plan_id, revision, application_id, source_run_id)
        );
        CREATE TABLE quantumguard.migration_plan_validations (
            organization_id uuid NOT NULL,
            plan_id uuid NOT NULL,
            revision integer NOT NULL,
            source_run_id uuid NOT NULL,
            plan_hash text NOT NULL,
            checkpoint_revision integer NOT NULL,
            inputs jsonb NOT NULL CHECK (
                jsonb_typeof(inputs) = 'object' AND octet_length(inputs::text) <= 4096
                AND (inputs ->> 'checkpoint_revision') IS NOT DISTINCT FROM checkpoint_revision::text
            ),
            input_sha256 text NOT NULL CHECK (input_sha256 ~ '^sha256:[0-9a-f]{64}$'),
            outcome text NOT NULL CHECK (outcome IN ('validated', 'needs_review', 'blocked')),
            report jsonb NOT NULL CHECK (
                jsonb_typeof(report) = 'object' AND octet_length(report::text) <= 262144
                AND (report ->> 'plan_hash') IS NOT DISTINCT FROM plan_hash
            ),
            recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (organization_id, plan_id, revision, input_sha256),
            FOREIGN KEY (organization_id, plan_id, revision, source_run_id, plan_hash)
                REFERENCES quantumguard.migration_plan_revisions
                    (organization_id, plan_id, revision, source_run_id, plan_hash),
            FOREIGN KEY (organization_id, source_run_id, checkpoint_revision)
                REFERENCES quantumguard.agent_checkpoints (organization_id, run_id, revision)
        );
        CREATE INDEX migration_plan_validation_latest ON quantumguard.migration_plan_validations
            (organization_id, plan_id, revision, recorded_at DESC, input_sha256 DESC);

        CREATE FUNCTION quantumguard.reject_migration_plan_mutation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'Migration plan records are append-only.' USING ERRCODE = '55000';
        END $$;
    """)
    for table in ("migration_plan_revisions", "migration_plan_validations"):
        op.execute(f"""
            ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY;
            GRANT SELECT ON quantumguard.{table} TO quantumguard_api;
            CREATE TRIGGER migration_plan_append_only
                BEFORE UPDATE OR DELETE OR TRUNCATE ON quantumguard.{table}
                FOR EACH STATEMENT EXECUTE FUNCTION quantumguard.reject_migration_plan_mutation();
        """)
    op.execute("""
        GRANT INSERT (organization_id, plan_id, revision, application_id, source_run_id,
            repository_id, snapshot, content, plan_hash)
            ON quantumguard.migration_plan_revisions TO quantumguard_api;
        GRANT INSERT (organization_id, plan_id, revision, source_run_id, plan_hash,
            checkpoint_revision, inputs, input_sha256, outcome, report)
            ON quantumguard.migration_plan_validations TO quantumguard_api;
    """)
    op.execute("""
        CREATE POLICY migration_plan_owner ON quantumguard.migration_plan_revisions TO quantumguard_api
        USING (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid AND EXISTS (
            SELECT 1 FROM quantumguard.agent_runs AS run
            WHERE (run.organization_id, run.id, run.application_id) =
                (migration_plan_revisions.organization_id, migration_plan_revisions.source_run_id,
                 migration_plan_revisions.application_id)
        ));
        CREATE POLICY migration_plan_validation_owner ON quantumguard.migration_plan_validations TO quantumguard_api
        USING (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid AND EXISTS (
            SELECT 1 FROM quantumguard.migration_plan_revisions AS plan
            WHERE (plan.organization_id, plan.plan_id, plan.revision) =
                (migration_plan_validations.organization_id, migration_plan_validations.plan_id,
                 migration_plan_validations.revision)
        ));
    """)
    op.execute("""
        CREATE FUNCTION quantumguard.migration_plan_active_evidence(query_profile jsonb, query_ranking text)
        RETURNS TABLE (corpus_sha256 text, matrix_version text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT idx.corpus_sha256, matrix.version
            FROM quantumguard.sessions AS s
            JOIN quantumguard.memberships AS m USING (organization_id, user_id)
            LEFT JOIN quantumguard.knowledge_retrieval_active AS pointer USING (organization_id)
            LEFT JOIN quantumguard.knowledge_retrieval_indexes AS idx
                ON (idx.organization_id, idx.id) = (s.organization_id, pointer.index_id)
                AND idx.corpus_sha256 = quantumguard.knowledge_corpus_sha256()
                AND idx.embedding_profile = query_profile AND idx.ranking_version = query_ranking
            LEFT JOIN quantumguard.library_compatibility_active AS matrix
                ON matrix.organization_id = s.organization_id
            WHERE s.token_digest = current_setting('qg.token', true)
              AND s.user_id = NULLIF(current_setting('qg.user', true), '')::uuid
              AND s.organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid
              AND s.revoked_at IS NULL AND m.active AND m.role IN ('admin', 'analyst')
              AND s.expires_at > statement_timestamp() AND s.idle_until > statement_timestamp()
        $$;
        REVOKE ALL ON FUNCTION quantumguard.migration_plan_active_evidence(jsonb, text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION quantumguard.migration_plan_active_evidence(jsonb, text) TO quantumguard_api;
    """)


def downgrade() -> None:
    op.execute("""
        DROP FUNCTION quantumguard.migration_plan_active_evidence(jsonb, text);
        DROP TABLE quantumguard.migration_plan_validations, quantumguard.migration_plan_revisions;
        DROP FUNCTION quantumguard.reject_migration_plan_mutation();
        ALTER TABLE quantumguard.agent_runs DROP CONSTRAINT agent_run_application;
    """)
