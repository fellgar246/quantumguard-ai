"""Persist append-only evaluation run reports with tenant Row-Level Security."""

from alembic import op

revision = "0027_evaluation_runs"
down_revision = "0026_signed_evidence"

DIGEST = "~ '^sha256:[0-9a-f]{64}$'"


def upgrade() -> None:
    op.execute(f"""
        CREATE TABLE quantumguard.evaluation_runs (
            organization_id uuid NOT NULL,
            id uuid NOT NULL,
            corpus_id text NOT NULL CHECK (corpus_id ~ '^[a-z0-9][a-z0-9-]{{2,63}}$'),
            corpus_version text NOT NULL CHECK (corpus_version ~ '^[0-9]+\\.[0-9]+\\.[0-9]+$'),
            split_filter text NOT NULL CHECK (split_filter IN ('all', 'dev', 'holdout')),
            provider_mode text NOT NULL CHECK (provider_mode IN ('simulated_offline', 'live_bedrock')),
            status text NOT NULL CHECK (status IN ('passed', 'failed')),
            total_cases integer NOT NULL CHECK (total_cases >= 0),
            passed_cases integer NOT NULL CHECK (passed_cases >= 0 AND passed_cases <= total_cases),
            failed_cases integer NOT NULL CHECK (failed_cases >= 0 AND failed_cases = total_cases - passed_cases),
            critical_failures integer NOT NULL CHECK (critical_failures >= 0 AND critical_failures <= failed_cases),
            report_sha256 text NOT NULL CHECK (report_sha256 {DIGEST}),
            report jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object'),
            recorded_by uuid NOT NULL,
            recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (organization_id, id),
            FOREIGN KEY (organization_id)
                REFERENCES quantumguard.organizations (id),
            FOREIGN KEY (organization_id, recorded_by)
                REFERENCES quantumguard.memberships (organization_id, user_id)
        );
        CREATE INDEX evaluation_runs_listing ON quantumguard.evaluation_runs
            (organization_id, recorded_at DESC, id DESC);
        CREATE INDEX evaluation_runs_filter ON quantumguard.evaluation_runs
            (organization_id, corpus_id, corpus_version, provider_mode, split_filter);

        CREATE FUNCTION quantumguard.reject_evaluation_run_mutation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'Evaluation run records are append-only.' USING ERRCODE = '55000';
        END $$;

        ALTER TABLE quantumguard.evaluation_runs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE quantumguard.evaluation_runs FORCE ROW LEVEL SECURITY;
        GRANT SELECT ON quantumguard.evaluation_runs TO quantumguard_api;
        GRANT INSERT (
            organization_id, id, corpus_id, corpus_version, split_filter,
            provider_mode, status, total_cases, passed_cases, failed_cases,
            critical_failures, report_sha256, report, recorded_by, recorded_at
        ) ON quantumguard.evaluation_runs TO quantumguard_api;
        CREATE TRIGGER evaluation_run_append_only
            BEFORE UPDATE OR DELETE OR TRUNCATE ON quantumguard.evaluation_runs
            FOR EACH STATEMENT EXECUTE FUNCTION quantumguard.reject_evaluation_run_mutation();
        CREATE POLICY evaluation_run_owner ON quantumguard.evaluation_runs TO quantumguard_api
            USING (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid)
            WITH CHECK (
                organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid
                AND recorded_by = NULLIF(current_setting('qg.user', true), '')::uuid
            );
    """)


def downgrade() -> None:
    op.execute("""
        DROP TABLE quantumguard.evaluation_runs;
        DROP FUNCTION quantumguard.reject_evaluation_run_mutation();
    """)
