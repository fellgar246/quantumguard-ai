"""Give the scan worker scoped lease and recovery storage."""

from alembic import op

revision = "0005_scan_leases"
down_revision = "0004_scan_jobs"

WORKER = "quantumguard_scan_worker"
ORGANIZATION = "nullif(current_setting('qg.organization', true), '')::uuid"


def upgrade() -> None:
    op.execute("""DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'quantumguard_scan_worker') THEN
            CREATE ROLE quantumguard_scan_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                NOINHERIT NOBYPASSRLS NOREPLICATION;
        END IF;
    END $$""")
    op.execute("""CREATE TABLE quantumguard.scan_runs (
        organization_id uuid NOT NULL,
        scan_id uuid NOT NULL,
        attempt_number smallint,
        status text NOT NULL CHECK (status IN ('completed', 'partial', 'failed', 'cancelled')),
        finished_at timestamptz NOT NULL,
        failure_code text,
        PRIMARY KEY (organization_id, scan_id),
        FOREIGN KEY (organization_id, scan_id) REFERENCES quantumguard.scan_jobs (organization_id, id),
        FOREIGN KEY (organization_id, scan_id, attempt_number)
            REFERENCES quantumguard.scan_attempts (organization_id, scan_id, number),
        CHECK ((status = 'failed') = (failure_code IS NOT NULL))
    )""")
    op.execute("""CREATE TABLE quantumguard.scan_outbox (
        organization_id uuid NOT NULL,
        event_id uuid NOT NULL DEFAULT gen_random_uuid(),
        event_type text NOT NULL,
        schema_version text NOT NULL DEFAULT '1.0',
        aggregate_id uuid NOT NULL,
        correlation_id uuid NOT NULL,
        occurred_at timestamptz NOT NULL,
        status text NOT NULL,
        PRIMARY KEY (organization_id, event_id),
        UNIQUE (organization_id, aggregate_id, event_type),
        FOREIGN KEY (organization_id, aggregate_id) REFERENCES quantumguard.scan_jobs (organization_id, id),
        CHECK ((event_type = 'scan.requested' AND status = 'queued') OR
               (event_type = 'scan.completed' AND status IN ('completed', 'partial', 'failed', 'cancelled')))
    )""")
    # Allow the table owner to read existing jobs while this migration holds its DDL lock.
    op.execute("ALTER TABLE quantumguard.scan_jobs NO FORCE ROW LEVEL SECURITY")
    op.execute("""INSERT INTO quantumguard.scan_outbox
        (organization_id, event_type, aggregate_id, correlation_id, occurred_at, status)
        SELECT organization_id, 'scan.requested', id, correlation_id, queued_at, 'queued'
        FROM quantumguard.scan_jobs""")
    op.execute("ALTER TABLE quantumguard.scan_jobs FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE INDEX scan_attempts_expired
        ON quantumguard.scan_attempts (organization_id, lease_expires_at, id)
        WHERE status IN ('running', 'lease_expired')""")
    op.execute("""CREATE INDEX scan_jobs_tenant_available
        ON quantumguard.scan_jobs (organization_id, available_at, id) WHERE status = 'queued'""")

    op.execute(f"GRANT USAGE ON SCHEMA quantumguard TO {WORKER}")
    for table in ("scan_jobs", "scan_attempts"):
        op.execute(f"""CREATE POLICY worker_tenant ON quantumguard.{table} TO {WORKER}
            USING (organization_id = {ORGANIZATION}) WITH CHECK (organization_id = {ORGANIZATION})""")
        op.execute(f"GRANT SELECT ON quantumguard.{table} TO {WORKER}")
    op.execute(f"""GRANT UPDATE (status, available_at, started_at, finished_at, failure_code)
        ON quantumguard.scan_jobs TO {WORKER}""")
    op.execute(f"GRANT INSERT ON quantumguard.scan_attempts TO {WORKER}")
    op.execute(f"""GRANT UPDATE (status, lease_expires_at, finished_at, failure_code)
        ON quantumguard.scan_attempts TO {WORKER}""")

    for table in ("scan_runs", "scan_outbox"):
        op.execute(f"ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"GRANT INSERT ON quantumguard.{table} TO {WORKER}")
    op.execute(f"""CREATE POLICY worker_runs ON quantumguard.scan_runs FOR INSERT TO {WORKER}
        WITH CHECK (organization_id = {ORGANIZATION})""")
    op.execute(f"""CREATE POLICY worker_events ON quantumguard.scan_outbox FOR INSERT TO {WORKER}
        WITH CHECK (organization_id = {ORGANIZATION} AND event_type = 'scan.completed')""")
    op.execute(f"""CREATE POLICY api_events ON quantumguard.scan_outbox FOR INSERT TO quantumguard_api
        WITH CHECK (organization_id = {ORGANIZATION} AND event_type = 'scan.requested')""")
    op.execute("GRANT INSERT ON quantumguard.scan_outbox TO quantumguard_api")
    op.execute(f"""CREATE POLICY worker_audit ON quantumguard.audit_events FOR INSERT TO {WORKER}
        WITH CHECK (organization_id = {ORGANIZATION} AND actor_id IS NULL AND event_type = 'scan.lease_recovered')""")
    op.execute(f"GRANT INSERT ON quantumguard.audit_events TO {WORKER}")


def downgrade() -> None:
    op.execute("DROP TABLE quantumguard.scan_outbox")
    op.execute("DROP TABLE quantumguard.scan_runs")
    op.execute("DROP INDEX quantumguard.scan_jobs_tenant_available")
    op.execute("DROP INDEX quantumguard.scan_attempts_expired")
    op.execute("DROP POLICY worker_audit ON quantumguard.audit_events")
    op.execute(f"REVOKE INSERT ON quantumguard.audit_events FROM {WORKER}")
    for table in ("scan_jobs", "scan_attempts"):
        op.execute(f"DROP POLICY worker_tenant ON quantumguard.{table}")
        op.execute(f"REVOKE SELECT, INSERT ON quantumguard.{table} FROM {WORKER}")
    op.execute(f"""REVOKE UPDATE (status, available_at, started_at, finished_at, failure_code)
        ON quantumguard.scan_jobs FROM {WORKER}""")
    op.execute(f"""REVOKE UPDATE (status, lease_expires_at, finished_at, failure_code)
        ON quantumguard.scan_attempts FROM {WORKER}""")
    op.execute(f"REVOKE USAGE ON SCHEMA quantumguard FROM {WORKER}")
