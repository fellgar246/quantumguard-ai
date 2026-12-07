"""Persist versioned risk policies and tenant-scoped immutable assessments."""

from alembic import op

revision = "0015_risk_assessments"
down_revision = "0014_tls_executor"

ORG = "nullif(current_setting('qg.organization', true), '')::uuid"


def upgrade() -> None:
    op.execute("""CREATE TABLE quantumguard.risk_rule_versions (
        version text PRIMARY KEY CHECK (version ~ '^[0-9]+\\.[0-9]+\\.[0-9]+$' AND length(version) <= 32),
        digest text NOT NULL UNIQUE CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
        catalog jsonb NOT NULL CHECK (jsonb_typeof(catalog) = 'object' AND octet_length(catalog::text) <= 131072),
        registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        UNIQUE (version, digest)
    )""")
    op.execute("GRANT SELECT ON quantumguard.risk_rule_versions TO quantumguard_api")
    op.execute("""CREATE TABLE quantumguard.risk_catalog_activations (
        organization_id uuid NOT NULL,
        id uuid NOT NULL,
        sequence bigint GENERATED ALWAYS AS IDENTITY,
        version text NOT NULL,
        digest text NOT NULL,
        activated_by uuid NOT NULL,
        activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY (organization_id, id),
        UNIQUE (organization_id, sequence),
        FOREIGN KEY (version, digest) REFERENCES quantumguard.risk_rule_versions (version, digest),
        FOREIGN KEY (organization_id, activated_by) REFERENCES quantumguard.memberships (organization_id, user_id)
    )""")
    op.execute("""CREATE TABLE quantumguard.risk_assessments (
        organization_id uuid NOT NULL,
        id uuid NOT NULL,
        application_id uuid NOT NULL,
        activation_id uuid NOT NULL,
        requested_by uuid NOT NULL,
        correlation_id uuid NOT NULL,
        assessed_on date NOT NULL,
        created_at timestamptz NOT NULL,
        input_digest text NOT NULL CHECK (input_digest ~ '^sha256:[0-9a-f]{64}$'),
        scan_id uuid,
        approved_snapshot text CHECK (approved_snapshot ~ '^(commit:[0-9a-f]{40}|sha256:[0-9a-f]{64})$'),
        inventory_coverage jsonb CHECK (jsonb_typeof(inventory_coverage) = 'object'),
        tls_sources jsonb NOT NULL CHECK (jsonb_typeof(tls_sources) = 'array' AND jsonb_array_length(tls_sources) <= 16),
        finding_count integer NOT NULL CHECK (finding_count BETWEEN 0 AND 4096),
        PRIMARY KEY (organization_id, id),
        FOREIGN KEY (organization_id, activation_id) REFERENCES quantumguard.risk_catalog_activations (organization_id, id),
        FOREIGN KEY (organization_id, application_id) REFERENCES quantumguard.applications (organization_id, id),
        FOREIGN KEY (organization_id, requested_by) REFERENCES quantumguard.memberships (organization_id, user_id),
        FOREIGN KEY (organization_id, scan_id) REFERENCES quantumguard.scan_jobs (organization_id, id),
        CHECK ((scan_id IS NULL) = (approved_snapshot IS NULL) AND (scan_id IS NULL) = (inventory_coverage IS NULL)),
        CHECK (scan_id IS NOT NULL OR jsonb_array_length(tls_sources) > 0),
        CHECK (assessed_on = (created_at AT TIME ZONE 'UTC')::date)
    )""")
    op.execute("""CREATE TABLE quantumguard.risk_findings (
        organization_id uuid NOT NULL,
        assessment_id uuid NOT NULL,
        position integer NOT NULL CHECK (position BETWEEN 1 AND 4096),
        id text NOT NULL CHECK (id ~ '^sha256:[0-9a-f]{64}$'),
        finding jsonb NOT NULL CHECK (jsonb_typeof(finding) = 'object' AND (finding ->> 'id') IS NOT DISTINCT FROM id),
        PRIMARY KEY (organization_id, assessment_id, position),
        UNIQUE (organization_id, assessment_id, id),
        FOREIGN KEY (organization_id, assessment_id) REFERENCES quantumguard.risk_assessments (organization_id, id)
    )""")
    for table in ("risk_catalog_activations", "risk_assessments", "risk_findings"):
        op.execute(f"ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"""CREATE POLICY risk_tenant_read ON quantumguard.{table} FOR SELECT TO quantumguard_api
            USING (organization_id = {ORG})""")
        op.execute(f"GRANT SELECT, INSERT ON quantumguard.{table} TO quantumguard_api")
    op.execute("""CREATE POLICY risk_activate ON quantumguard.risk_catalog_activations FOR INSERT TO quantumguard_api
        WITH CHECK (organization_id = nullif(current_setting('qg.organization', true), '')::uuid
            AND activated_by = nullif(current_setting('qg.user', true), '')::uuid AND EXISTS (
            SELECT 1 FROM quantumguard.memberships AS member
            WHERE member.organization_id = risk_catalog_activations.organization_id
              AND member.user_id = risk_catalog_activations.activated_by AND member.active AND member.role = 'admin'))""")
    op.execute("""CREATE POLICY risk_assess ON quantumguard.risk_assessments FOR INSERT TO quantumguard_api
        WITH CHECK (organization_id = nullif(current_setting('qg.organization', true), '')::uuid
            AND requested_by = nullif(current_setting('qg.user', true), '')::uuid AND EXISTS (
            SELECT 1 FROM quantumguard.memberships AS member
            WHERE member.organization_id = risk_assessments.organization_id AND member.user_id = risk_assessments.requested_by
              AND member.active AND member.role IN ('admin', 'analyst')))""")
    op.execute("""CREATE POLICY risk_persist_findings ON quantumguard.risk_findings FOR INSERT TO quantumguard_api
        WITH CHECK (organization_id = nullif(current_setting('qg.organization', true), '')::uuid AND EXISTS (
            SELECT 1 FROM quantumguard.risk_assessments AS assessment
            WHERE assessment.organization_id = risk_findings.organization_id
              AND assessment.id = risk_findings.assessment_id
              AND assessment.requested_by = nullif(current_setting('qg.user', true), '')::uuid
              AND risk_findings.position <= assessment.finding_count))""")


def downgrade() -> None:
    op.execute(
        "DROP TABLE quantumguard.risk_findings, quantumguard.risk_assessments, quantumguard.risk_catalog_activations, quantumguard.risk_rule_versions"
    )
