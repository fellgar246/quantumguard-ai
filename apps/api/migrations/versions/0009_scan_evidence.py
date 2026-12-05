"""Persist indexable redacted observations and enforce tenant and expiry on reads."""

from alembic import op

revision = "0009_scan_evidence"
down_revision = "0008_scan_cancellation"


def upgrade() -> None:
    op.execute("""DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'quantumguard_evidence_writer') THEN
            CREATE ROLE quantumguard_evidence_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                NOINHERIT NOBYPASSRLS NOREPLICATION;
        END IF;
    END $$""")
    op.execute("""CREATE TABLE quantumguard.scan_evidence (
        organization_id uuid NOT NULL,
        scan_id uuid NOT NULL,
        id uuid NOT NULL DEFAULT gen_random_uuid(),
        observation jsonb NOT NULL CHECK (jsonb_typeof(observation) = 'object'),
        asset_id text GENERATED ALWAYS AS (observation ->> 'asset_id') STORED NOT NULL
            CHECK (asset_id ~ '^sha256:[a-f0-9]{64}$'),
        PRIMARY KEY (organization_id, scan_id, id),
        FOREIGN KEY (organization_id, scan_id)
            REFERENCES quantumguard.scan_reports (organization_id, scan_id) ON DELETE CASCADE
    )""")
    op.execute("""CREATE INDEX scan_evidence_asset_page
        ON quantumguard.scan_evidence (organization_id, scan_id, asset_id, id)""")
    # Backfill retained reports while the migration holds the report table's DDL lock.
    op.execute("ALTER TABLE quantumguard.scan_reports NO FORCE ROW LEVEL SECURITY")
    op.execute("""INSERT INTO quantumguard.scan_evidence (organization_id, scan_id, observation)
        SELECT stored.organization_id, stored.scan_id, records.observation
        FROM quantumguard.scan_reports AS stored
        CROSS JOIN LATERAL jsonb_array_elements(stored.report -> 'evidence') AS records(observation)
        WHERE stored.expires_at > statement_timestamp()""")
    op.execute("ALTER TABLE quantumguard.scan_reports FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE FUNCTION quantumguard.project_scan_evidence()
        RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        BEGIN
            INSERT INTO quantumguard.scan_evidence (organization_id, scan_id, observation)
            SELECT NEW.organization_id, NEW.scan_id, records.observation
            FROM jsonb_array_elements(NEW.report -> 'evidence') AS records(observation);
            RETURN NEW;
        END;
        $$""")
    op.execute(
        "REVOKE ALL ON FUNCTION quantumguard.project_scan_evidence() FROM PUBLIC"
    )
    op.execute("""CREATE TRIGGER project_scan_evidence AFTER INSERT ON quantumguard.scan_reports
        FOR EACH ROW EXECUTE FUNCTION quantumguard.project_scan_evidence()""")
    op.execute(
        """ALTER FUNCTION quantumguard.project_scan_evidence() OWNER TO quantumguard_evidence_writer"""
    )
    op.execute("GRANT USAGE ON SCHEMA quantumguard TO quantumguard_evidence_writer")
    op.execute("ALTER TABLE quantumguard.scan_evidence ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE quantumguard.scan_evidence FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY publish_evidence ON quantumguard.scan_evidence
        FOR INSERT TO quantumguard_evidence_writer
        WITH CHECK (organization_id = nullif(current_setting('qg.organization', true), '')::uuid)""")
    op.execute("""GRANT INSERT (organization_id, scan_id, observation)
        ON quantumguard.scan_evidence TO quantumguard_evidence_writer""")
    op.execute("""CREATE POLICY api_retained_evidence ON quantumguard.scan_evidence
        FOR SELECT TO quantumguard_api
        USING (organization_id = nullif(current_setting('qg.organization', true), '')::uuid AND EXISTS (
            SELECT 1 FROM quantumguard.scan_runs AS run
            JOIN quantumguard.scan_reports AS stored
                ON (stored.organization_id, stored.scan_id) = (run.organization_id, run.scan_id)
            WHERE (run.organization_id, run.scan_id) = (scan_evidence.organization_id, scan_evidence.scan_id)
              AND run.evidence_expires_at > statement_timestamp()
        ))""")
    op.execute("GRANT SELECT ON quantumguard.scan_evidence TO quantumguard_api")


def downgrade() -> None:
    op.execute("DROP TRIGGER project_scan_evidence ON quantumguard.scan_reports")
    op.execute("DROP FUNCTION quantumguard.project_scan_evidence()")
    op.execute("DROP TABLE quantumguard.scan_evidence")
    op.execute("REVOKE USAGE ON SCHEMA quantumguard FROM quantumguard_evidence_writer")
