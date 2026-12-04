"""Create the tenant-isolated identity and asset registry."""

from alembic import op

revision = "0003_identity_and_assets"
down_revision = "0002_pgvector"

SCHEMA = "quantumguard"
RUNTIME = "quantumguard_api"
ORGANIZATION = "nullif(current_setting('qg.organization', true), '')::uuid"
USER = "nullif(current_setting('qg.user', true), '')::uuid"
SESSION_LOOKUP = "nullif(current_setting('qg.token', true), '')"
EMAIL = "nullif(current_setting('qg.email', true), '')"

TABLES = (
    """CREATE TABLE quantumguard.users (
        id uuid PRIMARY KEY, email text NOT NULL UNIQUE,
        password_hash text NOT NULL, CHECK (email = lower(email))
    )""",
    """CREATE TABLE quantumguard.organizations (
        id uuid PRIMARY KEY, name text NOT NULL UNIQUE
    )""",
    """CREATE TABLE quantumguard.memberships (
        organization_id uuid REFERENCES quantumguard.organizations (id),
        user_id uuid REFERENCES quantumguard.users (id),
        role text NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
        active boolean NOT NULL DEFAULT true,
        PRIMARY KEY (organization_id, user_id)
    )""",
    """CREATE TABLE quantumguard.sessions (
        token_digest text PRIMARY KEY, csrf_token text NOT NULL,
        organization_id uuid NOT NULL, user_id uuid NOT NULL,
        expires_at timestamptz NOT NULL, idle_until timestamptz NOT NULL,
        revoked_at timestamptz, CHECK (idle_until <= expires_at),
        FOREIGN KEY (organization_id, user_id)
            REFERENCES quantumguard.memberships (organization_id, user_id)
    )""",
    """CREATE TABLE quantumguard.applications (
        organization_id uuid REFERENCES quantumguard.organizations (id), id uuid,
        name text NOT NULL, owner text NOT NULL, environment text NOT NULL,
        criticality text NOT NULL, sensitivity text NOT NULL,
        confidentiality_until date NOT NULL,
        PRIMARY KEY (organization_id, id), UNIQUE (organization_id, name)
    )""",
    """CREATE TABLE quantumguard.repositories (
        organization_id uuid, application_id uuid, id uuid, name text NOT NULL,
        PRIMARY KEY (organization_id, application_id, id),
        UNIQUE (organization_id, application_id, name),
        FOREIGN KEY (organization_id, application_id)
            REFERENCES quantumguard.applications (organization_id, id)
    )""",
    """CREATE TABLE quantumguard.endpoints (
        organization_id uuid, application_id uuid, id uuid,
        host text NOT NULL, port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
        PRIMARY KEY (organization_id, application_id, id),
        UNIQUE (organization_id, application_id, host, port),
        FOREIGN KEY (organization_id, application_id)
            REFERENCES quantumguard.applications (organization_id, id)
    )""",
    """CREATE TABLE quantumguard.authorizations (
        organization_id uuid NOT NULL, application_id uuid NOT NULL, id uuid,
        repository_id uuid, snapshot text, endpoint_id uuid,
        granted_by uuid NOT NULL, granted_at timestamptz NOT NULL,
        expires_at timestamptz NOT NULL, revoked_at timestamptz, revoked_by uuid,
        PRIMARY KEY (organization_id, id),
        CHECK (expires_at > granted_at), CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
        CHECK ((repository_id IS NOT NULL AND endpoint_id IS NULL AND snapshot IS NOT NULL)
             OR (endpoint_id IS NOT NULL AND repository_id IS NULL AND snapshot IS NULL)),
        FOREIGN KEY (organization_id, application_id, repository_id)
            REFERENCES quantumguard.repositories (organization_id, application_id, id),
        FOREIGN KEY (organization_id, application_id, endpoint_id)
            REFERENCES quantumguard.endpoints (organization_id, application_id, id),
        FOREIGN KEY (organization_id, granted_by)
            REFERENCES quantumguard.memberships (organization_id, user_id),
        FOREIGN KEY (organization_id, revoked_by)
            REFERENCES quantumguard.memberships (organization_id, user_id)
    )""",
    """CREATE TABLE quantumguard.audit_events (
        id uuid PRIMARY KEY, organization_id uuid, actor_id uuid,
        correlation_id uuid NOT NULL, event_type text NOT NULL,
        outcome text NOT NULL CHECK (outcome IN ('success', 'denied')),
        resource_id uuid, occurred_at timestamptz NOT NULL, event_hash text NOT NULL
    )""",
    """CREATE TABLE quantumguard.login_rates (
        bucket text NOT NULL, window_start timestamptz NOT NULL,
        attempts integer NOT NULL, PRIMARY KEY (bucket, window_start)
    )""",
)


def protect(table: str) -> None:
    op.execute(f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY")


def tenant_policy(table: str) -> None:
    where = f"organization_id = {ORGANIZATION}"
    protect(table)
    op.execute(
        f"CREATE POLICY tenant_rows ON {SCHEMA}.{table} TO {RUNTIME} "
        f"USING ({where}) WITH CHECK ({where})"
    )


def upgrade() -> None:
    op.execute("""DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'quantumguard_api') THEN
            CREATE ROLE quantumguard_api NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                NOINHERIT NOBYPASSRLS NOREPLICATION;
        END IF;
    END $$""")
    for statement in TABLES:
        op.execute(statement)
    op.execute(f"GRANT USAGE ON SCHEMA {SCHEMA} TO {RUNTIME}")
    op.execute("CREATE INDEX membership_user ON quantumguard.memberships (user_id)")
    op.execute(
        "CREATE INDEX authorization_app ON quantumguard.authorizations (organization_id, application_id, id)"
    )
    op.execute(
        "CREATE INDEX audit_time ON quantumguard.audit_events (organization_id, occurred_at)"
    )
    op.execute("CREATE INDEX login_window ON quantumguard.login_rates (window_start)")

    for table in (
        "applications",
        "repositories",
        "endpoints",
        "authorizations",
        "memberships",
    ):
        tenant_policy(table)
        op.execute(f"GRANT SELECT, INSERT ON {SCHEMA}.{table} TO {RUNTIME}")
    op.execute(f"GRANT UPDATE ON {SCHEMA}.applications TO {RUNTIME}")
    op.execute(f"GRANT UPDATE (role, active) ON {SCHEMA}.memberships TO {RUNTIME}")
    op.execute(
        f"GRANT UPDATE (revoked_at, revoked_by) ON {SCHEMA}.authorizations TO {RUNTIME}"
    )
    op.execute(
        f"CREATE POLICY own_memberships ON {SCHEMA}.memberships FOR SELECT TO {RUNTIME} USING (user_id = {USER})"
    )

    protect("users")
    op.execute(
        f"CREATE POLICY own_identity ON {SCHEMA}.users FOR SELECT TO {RUNTIME} USING (id = {USER} OR email = {EMAIL})"
    )
    op.execute(f"GRANT SELECT ON {SCHEMA}.users TO {RUNTIME}")
    protect("organizations")
    op.execute("""CREATE POLICY member_organizations ON quantumguard.organizations FOR SELECT TO quantumguard_api
        USING (EXISTS (SELECT FROM quantumguard.memberships m
            WHERE m.organization_id = id AND m.user_id = nullif(current_setting('qg.user', true), '')::uuid
            AND m.active))""")
    op.execute(f"GRANT SELECT ON {SCHEMA}.organizations TO {RUNTIME}")
    protect("sessions")
    op.execute(f"""CREATE POLICY own_session ON {SCHEMA}.sessions TO {RUNTIME}
        USING (token_digest = {SESSION_LOOKUP} OR user_id = {USER}) WITH CHECK (user_id = {USER})""")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.sessions TO {RUNTIME}")

    protect("audit_events")
    op.execute(f"""CREATE POLICY scoped_audit ON {SCHEMA}.audit_events FOR INSERT TO {RUNTIME}
        WITH CHECK (organization_id IS NOT DISTINCT FROM {ORGANIZATION})""")
    op.execute(f"GRANT INSERT ON {SCHEMA}.audit_events TO {RUNTIME}")
    op.execute(
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON {SCHEMA}.login_rates TO {RUNTIME}"
    )


def downgrade() -> None:
    op.execute("DROP POLICY member_organizations ON quantumguard.organizations")
    for table in (
        "login_rates",
        "audit_events",
        "authorizations",
        "endpoints",
        "repositories",
        "applications",
        "sessions",
        "memberships",
        "organizations",
        "users",
    ):
        op.execute(f"DROP TABLE {SCHEMA}.{table}")
    op.execute(f"REVOKE USAGE ON SCHEMA {SCHEMA} FROM {RUNTIME}")
