"""Create tenant-scoped scan jobs, attempts and submission bindings."""

from alembic import op

revision = "0004_scan_jobs"
down_revision = "0003_identity_and_assets"

ORGANIZATION = "nullif(current_setting('qg.organization', true), '')::uuid"


def upgrade() -> None:
    op.execute("""ALTER TABLE quantumguard.authorizations ADD CONSTRAINT authorization_scan_scope
        UNIQUE (organization_id, id, application_id, repository_id, snapshot, expires_at)""")
    op.execute("""CREATE TABLE quantumguard.scan_jobs (
        organization_id uuid NOT NULL,
        id uuid NOT NULL,
        requested_by uuid NOT NULL,
        correlation_id uuid NOT NULL,
        authorization_id uuid NOT NULL,
        application_id uuid NOT NULL,
        repository_id uuid NOT NULL,
        snapshot text NOT NULL CHECK (snapshot ~ '^(commit:[a-f0-9]{40}|sha256:[a-f0-9]{64})$'),
        authorization_expires_at timestamptz NOT NULL,
        status text NOT NULL DEFAULT 'queued'
            CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
        queued_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
        available_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
        started_at timestamptz,
        finished_at timestamptz,
        cancel_requested_at timestamptz,
        cancel_requested_by uuid,
        failure_code text,
        PRIMARY KEY (organization_id, id),
        FOREIGN KEY (organization_id, requested_by)
            REFERENCES quantumguard.memberships (organization_id, user_id),
        FOREIGN KEY (organization_id, cancel_requested_by)
            REFERENCES quantumguard.memberships (organization_id, user_id),
        FOREIGN KEY (
            organization_id, authorization_id, application_id, repository_id, snapshot, authorization_expires_at
        ) REFERENCES quantumguard.authorizations (
            organization_id, id, application_id, repository_id, snapshot, expires_at
        ),
        CHECK (available_at >= queued_at),
        CHECK (started_at >= queued_at),
        CHECK (finished_at >= queued_at AND (started_at IS NULL OR finished_at >= started_at)),
        CHECK ((status IN ('queued', 'running')) = (finished_at IS NULL)),
        CHECK (status NOT IN ('running', 'completed', 'partial') OR started_at IS NOT NULL),
        CHECK ((status = 'failed') = (failure_code IS NOT NULL)),
        CHECK ((cancel_requested_at IS NULL) = (cancel_requested_by IS NULL)),
        CHECK (cancel_requested_at >= queued_at),
        CHECK (status <> 'cancelled' OR cancel_requested_at IS NOT NULL)
    )""")
    op.execute("""CREATE TABLE quantumguard.scan_attempts (
        organization_id uuid NOT NULL,
        scan_id uuid NOT NULL,
        id uuid NOT NULL,
        number smallint NOT NULL CHECK (number BETWEEN 1 AND 3),
        status text NOT NULL CHECK (status IN ('running', 'completed', 'partial', 'failed', 'lease_expired', 'cancelled')),
        claimed_at timestamptz NOT NULL,
        lease_expires_at timestamptz NOT NULL CHECK (lease_expires_at > claimed_at),
        finished_at timestamptz CHECK (finished_at >= claimed_at),
        failure_code text,
        PRIMARY KEY (organization_id, id),
        UNIQUE (organization_id, scan_id, number),
        FOREIGN KEY (organization_id, scan_id) REFERENCES quantumguard.scan_jobs (organization_id, id),
        CHECK ((status = 'running') = (finished_at IS NULL)),
        CHECK ((status IN ('failed', 'lease_expired')) = (failure_code IS NOT NULL))
    )""")
    op.execute("""CREATE TABLE quantumguard.scan_idempotency (
        organization_id uuid NOT NULL,
        key_hash text NOT NULL CHECK (key_hash ~ '^[a-f0-9]{64}$'),
        request_hash text NOT NULL CHECK (request_hash ~ '^[a-f0-9]{64}$'),
        scan_id uuid NOT NULL,
        PRIMARY KEY (organization_id, key_hash),
        UNIQUE (organization_id, scan_id),
        FOREIGN KEY (organization_id, scan_id) REFERENCES quantumguard.scan_jobs (organization_id, id)
            DEFERRABLE INITIALLY DEFERRED
    )""")
    op.execute("""CREATE INDEX scan_jobs_history
        ON quantumguard.scan_jobs (organization_id, queued_at DESC, id DESC)""")
    op.execute("""CREATE INDEX scan_jobs_available
        ON quantumguard.scan_jobs (available_at, organization_id, id) WHERE status = 'queued'""")
    op.execute("""CREATE UNIQUE INDEX scan_attempts_running
        ON quantumguard.scan_attempts (organization_id, scan_id) WHERE status = 'running'""")

    for table in ("scan_jobs", "scan_attempts", "scan_idempotency"):
        op.execute(f"ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"""CREATE POLICY tenant_rows ON quantumguard.{table} TO quantumguard_api
            USING (organization_id = {ORGANIZATION}) WITH CHECK (organization_id = {ORGANIZATION})""")
        op.execute(f"GRANT SELECT ON quantumguard.{table} TO quantumguard_api")
    op.execute("""GRANT INSERT (
        organization_id, id, requested_by, correlation_id, authorization_id, application_id,
        repository_id, snapshot, authorization_expires_at
    ) ON quantumguard.scan_jobs TO quantumguard_api""")
    op.execute("GRANT INSERT ON quantumguard.scan_idempotency TO quantumguard_api")
    op.execute(
        "GRANT UPDATE (request_hash, scan_id) ON quantumguard.scan_idempotency TO quantumguard_api"
    )


def downgrade() -> None:
    for table in ("scan_idempotency", "scan_attempts", "scan_jobs"):
        op.execute(f"DROP TABLE quantumguard.{table}")
    op.execute(
        "ALTER TABLE quantumguard.authorizations DROP CONSTRAINT authorization_scan_scope"
    )
