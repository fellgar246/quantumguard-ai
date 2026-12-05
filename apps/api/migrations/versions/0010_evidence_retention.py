"""Configure evidence retention and allow the scoped removal of due reports."""

from alembic import op

revision = "0010_evidence_retention"
down_revision = "0009_scan_evidence"


def upgrade() -> None:
    op.execute("""ALTER TABLE quantumguard.organizations ADD COLUMN evidence_retention_days
        smallint NOT NULL DEFAULT 30 CHECK (evidence_retention_days >= 0)""")
    op.execute("""CREATE POLICY worker_retention_read ON quantumguard.organizations
        FOR SELECT TO quantumguard_scan_worker
        USING (id = nullif(current_setting('qg.organization', true), '')::uuid)""")
    # A column-level UPDATE privilege allows the worker to take a lock, while RLS denies writes.
    op.execute("""CREATE POLICY worker_retention_lock ON quantumguard.organizations
        FOR UPDATE TO quantumguard_scan_worker
        USING (id = nullif(current_setting('qg.organization', true), '')::uuid) WITH CHECK (false)""")
    op.execute("""GRANT SELECT (id, evidence_retention_days), UPDATE (evidence_retention_days)
        ON quantumguard.organizations TO quantumguard_scan_worker""")

    op.execute("""DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'quantumguard_scan_retention') THEN
            CREATE ROLE quantumguard_scan_retention NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                NOINHERIT NOBYPASSRLS NOREPLICATION;
        END IF;
    END $$""")
    op.execute("GRANT USAGE ON SCHEMA quantumguard TO quantumguard_scan_retention")
    op.execute("""CREATE INDEX scan_reports_retention_deadline
        ON quantumguard.scan_reports (organization_id, expires_at, scan_id)""")
    op.execute("""CREATE POLICY retention_due_runs ON quantumguard.scan_runs
        FOR SELECT TO quantumguard_scan_retention
        USING (organization_id = nullif(current_setting('qg.organization', true), '')::uuid
            AND evidence_expires_at <= statement_timestamp())""")
    op.execute("""GRANT SELECT (organization_id, scan_id, evidence_expires_at)
        ON quantumguard.scan_runs TO quantumguard_scan_retention""")
    op.execute("""CREATE POLICY retention_due_reports ON quantumguard.scan_reports
        TO quantumguard_scan_retention
        USING (organization_id = nullif(current_setting('qg.organization', true), '')::uuid
            AND expires_at <= statement_timestamp()
            AND EXISTS (
                SELECT 1 FROM quantumguard.scan_runs AS run
                WHERE (run.organization_id, run.scan_id) = (scan_reports.organization_id, scan_reports.scan_id)
            )
        ) WITH CHECK (false)""")
    op.execute("""GRANT SELECT (organization_id, scan_id, expires_at), UPDATE (expires_at), DELETE
        ON quantumguard.scan_reports TO quantumguard_scan_retention""")


def downgrade() -> None:
    op.execute("DROP POLICY retention_due_reports ON quantumguard.scan_reports")
    op.execute("""REVOKE SELECT (organization_id, scan_id, expires_at), UPDATE (expires_at), DELETE
        ON quantumguard.scan_reports FROM quantumguard_scan_retention""")
    op.execute("DROP POLICY retention_due_runs ON quantumguard.scan_runs")
    op.execute("""REVOKE SELECT (organization_id, scan_id, evidence_expires_at)
        ON quantumguard.scan_runs FROM quantumguard_scan_retention""")
    op.execute("DROP INDEX quantumguard.scan_reports_retention_deadline")
    op.execute("REVOKE USAGE ON SCHEMA quantumguard FROM quantumguard_scan_retention")
    op.execute("DROP POLICY worker_retention_lock ON quantumguard.organizations")
    op.execute("DROP POLICY worker_retention_read ON quantumguard.organizations")
    op.execute("""REVOKE SELECT (id, evidence_retention_days), UPDATE (evidence_retention_days)
        ON quantumguard.organizations FROM quantumguard_scan_worker""")
    op.execute(
        "ALTER TABLE quantumguard.organizations DROP COLUMN evidence_retention_days"
    )
