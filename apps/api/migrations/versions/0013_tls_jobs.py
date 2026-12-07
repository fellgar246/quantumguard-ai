"""Store tenant-scoped TLS fixture bindings, jobs and immutable attempt results."""

from alembic import op

revision = "0013_tls_jobs"
down_revision = "0012_cbom_versions"

ORG = "nullif(current_setting('qg.organization', true), '')::uuid"
ACTOR = "nullif(current_setting('qg.user', true), '')::uuid"
API = "quantumguard_api"
WORKER = "quantumguard_tls_worker"

LOCK_COLUMNS = (
    ("memberships", "organization_id, user_id, active, role", "active"),
    (
        "authorizations",
        "organization_id, id, application_id, endpoint_id, expires_at, revoked_at",
        "revoked_at",
    ),
    ("endpoints", "organization_id, application_id, id, host, port", "port"),
    ("tls_fixture_scopes", "*", "id"),
    ("tls_jobs", "*", "id"),
)


def upgrade() -> None:
    op.execute("""DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'quantumguard_tls_worker') THEN
            CREATE ROLE quantumguard_tls_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                NOINHERIT NOBYPASSRLS NOREPLICATION;
        END IF;
    END $$""")
    op.execute(f"GRANT USAGE ON SCHEMA quantumguard TO {WORKER}")
    op.execute("""CREATE TABLE quantumguard.tls_fixture_scopes (
        organization_id uuid NOT NULL,
        id uuid NOT NULL,
        authorization_id uuid NOT NULL,
        application_id uuid NOT NULL,
        endpoint_id uuid NOT NULL,
        authorization_expires_at timestamptz NOT NULL,
        host text NOT NULL CHECK (length(host) <= 253 AND host ~ '^[a-z0-9][a-z0-9.-]*\\.test$'),
        port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
        address inet NOT NULL CHECK (address = '127.0.0.1/32'::inet),
        profile_id text NOT NULL CHECK (profile_id IN ('tls13-x25519-v1', 'tls13-x25519mlkem768-v1')),
        trust_bundle_id text NOT NULL CHECK (trust_bundle_id ~ '^sha256:[a-f0-9]{64}$'),
        policy_revision text NOT NULL CHECK (policy_revision = 'fixture-loopback-v1'),
        PRIMARY KEY (organization_id, id),
        UNIQUE (organization_id, authorization_id, profile_id),
        FOREIGN KEY (organization_id, authorization_id)
            REFERENCES quantumguard.authorizations (organization_id, id),
        FOREIGN KEY (organization_id, application_id, endpoint_id)
            REFERENCES quantumguard.endpoints (organization_id, application_id, id)
    )""")
    op.execute("""CREATE TABLE quantumguard.tls_jobs (
        organization_id uuid NOT NULL,
        id uuid NOT NULL,
        scope_id uuid NOT NULL,
        requested_by uuid NOT NULL,
        correlation_id uuid NOT NULL,
        queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY (organization_id, id),
        FOREIGN KEY (organization_id, scope_id)
            REFERENCES quantumguard.tls_fixture_scopes (organization_id, id),
        FOREIGN KEY (organization_id, requested_by)
            REFERENCES quantumguard.memberships (organization_id, user_id)
    )""")
    op.execute("""CREATE TABLE quantumguard.tls_attempts (
        organization_id uuid NOT NULL,
        job_id uuid NOT NULL,
        id uuid NOT NULL,
        status text NOT NULL CHECK (status IN ('completed', 'blocked', 'failed')),
        started_at timestamptz NOT NULL,
        finished_at timestamptz NOT NULL CHECK (finished_at >= started_at),
        failure_code text,
        evidence jsonb,
        PRIMARY KEY (organization_id, id),
        UNIQUE (organization_id, job_id),
        FOREIGN KEY (organization_id, job_id) REFERENCES quantumguard.tls_jobs (organization_id, id),
        CHECK ((status = 'completed' AND failure_code IS NULL AND evidence IS NOT NULL)
            OR (status = 'blocked' AND failure_code IS NOT NULL AND evidence IS NULL
                AND failure_code IN ('authorization_inactive', 'requester_not_permitted', 'scope_mismatch'))
            OR (status = 'failed' AND failure_code IS NOT NULL AND evidence IS NULL
                AND failure_code = 'invalid_tls_evidence')),
        CHECK (evidence IS NULL OR (
            jsonb_typeof(evidence) = 'object' AND octet_length(evidence::text) <= 4096
            AND (evidence ->> 'schema_version') IS NOT DISTINCT FROM '1'
            AND (evidence ->> 'source') IS NOT DISTINCT FROM 'fixture'))
    )""")
    for table in ("tls_fixture_scopes", "tls_jobs", "tls_attempts"):
        op.execute(f"ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"""CREATE POLICY tls_tenant_read ON quantumguard.{table} FOR SELECT TO {API}, {WORKER}
            USING (organization_id = {ORG})""")
        op.execute(f"GRANT SELECT ON quantumguard.{table} TO {API}, {WORKER}")

    op.execute(f"""CREATE POLICY tls_submit ON quantumguard.tls_jobs FOR INSERT TO {API}
        WITH CHECK (organization_id = {ORG} AND requested_by = {ACTOR})""")
    op.execute(f"GRANT INSERT ON quantumguard.tls_jobs TO {API}")
    op.execute(f"""CREATE POLICY tls_publish ON quantumguard.tls_attempts FOR INSERT TO {WORKER}
        WITH CHECK (organization_id = {ORG})""")
    op.execute(f"GRANT INSERT ON quantumguard.tls_attempts TO {WORKER}")
    for table, columns, lock_column in LOCK_COLUMNS:
        if columns != "*":
            op.execute(f"""CREATE POLICY tls_worker_read ON quantumguard.{table} FOR SELECT TO {WORKER}
                USING (organization_id = {ORG})""")
            op.execute(f"GRANT SELECT ({columns}) ON quantumguard.{table} TO {WORKER}")
        # A row lock needs an UPDATE grant. The policy permits locking and rejects writes.
        op.execute(f"""CREATE POLICY tls_worker_lock ON quantumguard.{table} FOR UPDATE TO {WORKER}
            USING (organization_id = {ORG}) WITH CHECK (false)""")
        op.execute(f"GRANT UPDATE ({lock_column}) ON quantumguard.{table} TO {WORKER}")


def downgrade() -> None:
    for table in ("tls_attempts", "tls_jobs", "tls_fixture_scopes"):
        op.execute(f"DROP TABLE quantumguard.{table}")
    for table, columns, lock_column in LOCK_COLUMNS:
        if columns != "*":
            op.execute(f"DROP POLICY tls_worker_lock ON quantumguard.{table}")
            op.execute(f"DROP POLICY tls_worker_read ON quantumguard.{table}")
            privileges = f"SELECT ({columns}), UPDATE ({lock_column})"
            op.execute(f"REVOKE {privileges} ON quantumguard.{table} FROM {WORKER}")
    op.execute(f"REVOKE USAGE ON SCHEMA quantumguard FROM {WORKER}")
