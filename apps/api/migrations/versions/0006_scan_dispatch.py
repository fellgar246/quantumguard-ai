"""Permit scoped dispatch checks and append-only validated scanner reports."""

from alembic import op

revision = "0006_scan_dispatch"
down_revision = "0005_scan_leases"

WORKER = "quantumguard_scan_worker"
ORGANIZATION = "nullif(current_setting('qg.organization', true), '')::uuid"
LOCK_COLUMNS = (
    ("memberships", "organization_id, user_id, role, active", "active"),
    (
        "authorizations",
        "organization_id, id, application_id, repository_id, snapshot, expires_at, revoked_at",
        "revoked_at",
    ),
)


def upgrade() -> None:
    for table, read_columns, lock_column in LOCK_COLUMNS:
        op.execute(f"""CREATE POLICY scan_worker_read ON quantumguard.{table} FOR SELECT TO {WORKER}
            USING (organization_id = {ORGANIZATION})""")
        # PostgreSQL requires an UPDATE grant for row locks. The policy rejects writes.
        op.execute(f"""CREATE POLICY scan_worker_lock ON quantumguard.{table} FOR UPDATE TO {WORKER}
            USING (organization_id = {ORGANIZATION}) WITH CHECK (false)""")
        op.execute(
            f"GRANT SELECT ({read_columns}), UPDATE ({lock_column}) ON quantumguard.{table} TO {WORKER}"
        )

    op.execute("""ALTER TABLE quantumguard.scan_attempts ADD COLUMN dispatched_at timestamptz
        CHECK (dispatched_at >= claimed_at)""")
    op.execute(
        f"GRANT UPDATE (dispatched_at) ON quantumguard.scan_attempts TO {WORKER}"
    )
    op.execute(f"""ALTER POLICY worker_audit ON quantumguard.audit_events
        WITH CHECK (organization_id = {ORGANIZATION} AND actor_id IS NULL AND (
            (event_type = 'scan.lease_recovered' AND outcome = 'success') OR
            (event_type = 'scan.dispatch_denied' AND outcome = 'denied')
        ))""")
    op.execute("""CREATE TABLE quantumguard.scan_reports (
        organization_id uuid NOT NULL,
        scan_id uuid NOT NULL,
        input_manifest_digest text NOT NULL CHECK (input_manifest_digest ~ '^sha256:[a-f0-9]{64}$'),
        processed_manifest_digest text NOT NULL CHECK (processed_manifest_digest ~ '^sha256:[a-f0-9]{64}$'),
        expires_at timestamptz NOT NULL,
        report jsonb NOT NULL,
        PRIMARY KEY (organization_id, scan_id),
        FOREIGN KEY (organization_id, scan_id) REFERENCES quantumguard.scan_runs (organization_id, scan_id),
        CHECK (jsonb_typeof(report) = 'object'),
        CHECK ((report ->> 'schema_version') IS NOT DISTINCT FROM '1.3'),
        CHECK ((report ->> 'snapshot_id') IS NOT DISTINCT FROM processed_manifest_digest)
    )""")
    op.execute("ALTER TABLE quantumguard.scan_reports ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE quantumguard.scan_reports FORCE ROW LEVEL SECURITY")
    op.execute(f"""CREATE POLICY scan_worker_reports ON quantumguard.scan_reports FOR INSERT TO {WORKER}
        WITH CHECK (organization_id = {ORGANIZATION})""")
    op.execute(f"GRANT INSERT ON quantumguard.scan_reports TO {WORKER}")


def downgrade() -> None:
    op.execute("DROP TABLE quantumguard.scan_reports")
    op.execute(f"""ALTER POLICY worker_audit ON quantumguard.audit_events
        WITH CHECK (organization_id = {ORGANIZATION} AND actor_id IS NULL AND event_type = 'scan.lease_recovered')""")
    op.execute(
        f"REVOKE UPDATE (dispatched_at) ON quantumguard.scan_attempts FROM {WORKER}"
    )
    op.execute("ALTER TABLE quantumguard.scan_attempts DROP COLUMN dispatched_at")
    op.execute("""REVOKE SELECT (organization_id, user_id, role, active), UPDATE (active)
        ON quantumguard.memberships FROM quantumguard_scan_worker""")
    op.execute("""REVOKE SELECT (organization_id, id, application_id, repository_id, snapshot, expires_at, revoked_at),
        UPDATE (revoked_at) ON quantumguard.authorizations FROM quantumguard_scan_worker""")
    for table, _, _ in LOCK_COLUMNS:
        op.execute(f"DROP POLICY scan_worker_lock ON quantumguard.{table}")
        op.execute(f"DROP POLICY scan_worker_read ON quantumguard.{table}")
