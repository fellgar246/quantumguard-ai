"""Persist actor-scoped agent runs and immutable checkpoint revisions."""

from alembic import op

revision = "0021_agent_checkpoints"
down_revision = "0020_provider_quota"


def upgrade() -> None:
    # Allow the bounded tool receipts plus checkpoint fields and JSONB formatting.
    op.execute("""
        CREATE TABLE quantumguard.agent_runs (
            organization_id uuid NOT NULL,
            id uuid NOT NULL,
            application_id uuid NOT NULL,
            actor_id uuid NOT NULL,
            submission_id uuid NOT NULL,
            revision integer NOT NULL DEFAULT 0 CHECK (revision >= 0),
            PRIMARY KEY (organization_id, id),
            UNIQUE (organization_id, actor_id, submission_id),
            FOREIGN KEY (organization_id, application_id)
                REFERENCES quantumguard.applications (organization_id, id),
            FOREIGN KEY (organization_id, actor_id)
                REFERENCES quantumguard.memberships (organization_id, user_id)
        );

        CREATE TABLE quantumguard.agent_checkpoints (
            organization_id uuid NOT NULL,
            run_id uuid NOT NULL,
            revision integer NOT NULL CHECK (revision >= 0),
            state jsonb NOT NULL CHECK (
                jsonb_typeof(state) = 'object'
                AND octet_length(state::text) <= 4194304
                AND (state ->> 'run_id') IS NOT DISTINCT FROM run_id::text
                AND (state #>> '{scope,organization_id}') IS NOT DISTINCT FROM organization_id::text
            ),
            recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (organization_id, run_id, revision),
            FOREIGN KEY (organization_id, run_id)
                REFERENCES quantumguard.agent_runs (organization_id, id)
        );

        ALTER TABLE quantumguard.agent_runs ADD CONSTRAINT agent_run_head
            FOREIGN KEY (organization_id, id, revision)
            REFERENCES quantumguard.agent_checkpoints (organization_id, run_id, revision)
            DEFERRABLE INITIALLY DEFERRED;
    """)
    for table in ("agent_runs", "agent_checkpoints"):
        op.execute(f"ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY")
    # For an ALL policy PostgreSQL also uses USING as WITH CHECK when omitted.
    op.execute("""
        CREATE POLICY agent_run_owner ON quantumguard.agent_runs TO quantumguard_api
        USING (
            organization_id = nullif(current_setting('qg.organization', true), '')::uuid
            AND actor_id = nullif(current_setting('qg.user', true), '')::uuid
            AND EXISTS (
                SELECT 1 FROM quantumguard.memberships AS member
                WHERE member.organization_id = agent_runs.organization_id
                  AND member.user_id = agent_runs.actor_id
                  AND member.active AND member.role IN ('admin', 'analyst')
            )
        );

        CREATE POLICY agent_checkpoint_owner ON quantumguard.agent_checkpoints TO quantumguard_api
        USING (
            organization_id = nullif(current_setting('qg.organization', true), '')::uuid
            AND EXISTS (
                SELECT 1 FROM quantumguard.agent_runs AS run
                WHERE run.organization_id = agent_checkpoints.organization_id
                  AND run.id = agent_checkpoints.run_id
            )
        );
    """)
    op.execute("""
        GRANT SELECT, INSERT ON quantumguard.agent_runs, quantumguard.agent_checkpoints TO quantumguard_api;
        GRANT UPDATE (revision) ON quantumguard.agent_runs TO quantumguard_api;
    """)


def downgrade() -> None:
    op.execute("ALTER TABLE quantumguard.agent_runs DROP CONSTRAINT agent_run_head")
    op.execute("DROP TABLE quantumguard.agent_checkpoints, quantumguard.agent_runs")
