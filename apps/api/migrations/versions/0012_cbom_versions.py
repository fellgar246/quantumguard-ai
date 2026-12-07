"""Store immutable CBOM versions and enforce tenant-scoped artifact retention."""

from alembic import op

revision = "0012_cbom_versions"
down_revision = "0011_audit_retention"

ORG = "nullif(current_setting('qg.organization', true), '')::uuid"
ACTOR = "nullif(current_setting('qg.user', true), '')::uuid"
RUNTIME = "quantumguard_api"
RETENTION = "quantumguard_scan_retention"


def upgrade() -> None:
    op.execute("""CREATE TABLE quantumguard.cbom_versions (
        organization_id uuid NOT NULL,
        id uuid NOT NULL,
        application_id uuid NOT NULL,
        repository_id uuid NOT NULL,
        published_at timestamptz NOT NULL,
        expires_at timestamptz NOT NULL CHECK (expires_at > published_at),
        marker_expires_at timestamptz NOT NULL CHECK (marker_expires_at >= expires_at),
        PRIMARY KEY (organization_id, id),
        FOREIGN KEY (organization_id, application_id, repository_id)
            REFERENCES quantumguard.repositories (organization_id, application_id, id)
    )""")
    op.execute("""CREATE TABLE quantumguard.cbom_payloads (
        organization_id uuid NOT NULL,
        version_id uuid NOT NULL,
        fingerprint text NOT NULL CHECK (fingerprint ~ '^sha256:[0-9a-f]{64}$'),
        artifact bytea NOT NULL CHECK (octet_length(artifact) BETWEEN 1 AND 8388608),
        artifact_sha256 text NOT NULL CHECK (artifact_sha256 ~ '^sha256:[0-9a-f]{64}$'),
        semantic_digest text NOT NULL CHECK (semantic_digest ~ '^sha256:[0-9a-f]{64}$'),
        coverage_digest text NOT NULL CHECK (coverage_digest ~ '^sha256:[0-9a-f]{64}$'),
        asset_count integer NOT NULL CHECK (asset_count BETWEEN 0 AND 4096),
        metadata jsonb NOT NULL CHECK (jsonb_typeof(metadata) = 'object'),
        PRIMARY KEY (organization_id, version_id),
        FOREIGN KEY (organization_id, version_id)
            REFERENCES quantumguard.cbom_versions (organization_id, id) ON DELETE CASCADE
    )""")
    op.execute("""CREATE TABLE quantumguard.cbom_sources (
        organization_id uuid NOT NULL,
        scan_id uuid NOT NULL,
        version_id uuid NOT NULL,
        evidence_expires_at timestamptz NOT NULL,
        PRIMARY KEY (organization_id, scan_id),
        FOREIGN KEY (organization_id, version_id)
            REFERENCES quantumguard.cbom_versions (organization_id, id) ON DELETE CASCADE,
        FOREIGN KEY (organization_id, scan_id)
            REFERENCES quantumguard.scan_jobs (organization_id, id)
    )""")
    op.execute("""CREATE TABLE quantumguard.cbom_export_grants (
        organization_id uuid NOT NULL,
        application_id uuid NOT NULL,
        repository_id uuid NOT NULL,
        user_id uuid NOT NULL,
        expires_at timestamptz NOT NULL,
        PRIMARY KEY (organization_id, application_id, repository_id, user_id),
        FOREIGN KEY (organization_id, application_id, repository_id)
            REFERENCES quantumguard.repositories (organization_id, application_id, id),
        FOREIGN KEY (organization_id, user_id)
            REFERENCES quantumguard.memberships (organization_id, user_id)
    )""")
    for table in ("cbom_versions", "cbom_payloads", "cbom_sources", "cbom_export_grants"):
        op.execute(f"ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY")

    op.execute("""CREATE INDEX cbom_history
        ON quantumguard.cbom_versions (organization_id, application_id, published_at DESC, id DESC)""")
    op.execute("""CREATE INDEX cbom_payload_deadline
        ON quantumguard.cbom_versions (organization_id, expires_at, id)""")
    op.execute("""CREATE INDEX cbom_marker_deadline
        ON quantumguard.cbom_versions (organization_id, marker_expires_at, id)""")
    op.execute("""CREATE INDEX cbom_payload_fingerprint
        ON quantumguard.cbom_payloads (organization_id, fingerprint)""")
    op.execute("""CREATE INDEX cbom_source_deadline
        ON quantumguard.cbom_sources (organization_id, version_id, evidence_expires_at)""")

    for table in ("cbom_versions", "cbom_sources"):
        op.execute(f"""CREATE POLICY cbom_scope ON quantumguard.{table} TO {RUNTIME}
            USING (organization_id = {ORG}) WITH CHECK (organization_id = {ORG})""")
        op.execute(f"GRANT SELECT, INSERT ON quantumguard.{table} TO {RUNTIME}")

    visible = """EXISTS (
        SELECT 1 FROM quantumguard.cbom_versions AS version
        WHERE (version.organization_id, version.id) = (cbom_payloads.organization_id, cbom_payloads.version_id)
          AND version.expires_at > statement_timestamp()
    )"""
    op.execute(f"""CREATE POLICY cbom_live_payload ON quantumguard.cbom_payloads TO {RUNTIME}
        USING (organization_id = {ORG} AND {visible})
        WITH CHECK (organization_id = {ORG} AND {visible})""")
    op.execute(f"GRANT SELECT, INSERT ON quantumguard.cbom_payloads TO {RUNTIME}")
    op.execute(f"""CREATE POLICY cbom_own_export_grant ON quantumguard.cbom_export_grants FOR SELECT TO {RUNTIME}
        USING (organization_id = {ORG} AND user_id = {ACTOR} AND expires_at > statement_timestamp())""")
    op.execute(f"GRANT SELECT ON quantumguard.cbom_export_grants TO {RUNTIME}")

    op.execute(f"""CREATE POLICY retention_cbom_sources ON quantumguard.cbom_sources FOR SELECT TO {RETENTION}
        USING (organization_id = {ORG})""")
    op.execute(f"""GRANT SELECT (organization_id, version_id, evidence_expires_at)
        ON quantumguard.cbom_sources TO {RETENTION}""")
    op.execute(f"""CREATE POLICY retention_cbom_due ON quantumguard.cbom_versions FOR SELECT TO {RETENTION}
        USING (organization_id = {ORG} AND expires_at <= statement_timestamp())""")
    op.execute("""CREATE POLICY retention_cbom_marker ON quantumguard.cbom_versions TO quantumguard_scan_retention
        USING (organization_id = nullif(current_setting('qg.organization', true), '')::uuid
            AND marker_expires_at <= statement_timestamp()
            AND NOT EXISTS (SELECT 1 FROM quantumguard.cbom_sources AS source
                WHERE (source.organization_id, source.version_id) = (cbom_versions.organization_id, cbom_versions.id)
                  AND source.evidence_expires_at > statement_timestamp())) WITH CHECK (false)""")
    op.execute(f"""GRANT SELECT (organization_id, id, marker_expires_at, expires_at), UPDATE (marker_expires_at), DELETE
        ON quantumguard.cbom_versions TO {RETENTION}""")
    op.execute("""CREATE POLICY retention_cbom_payload ON quantumguard.cbom_payloads TO quantumguard_scan_retention
        USING (organization_id = nullif(current_setting('qg.organization', true), '')::uuid AND EXISTS (
            SELECT 1 FROM quantumguard.cbom_versions AS version
            WHERE (version.organization_id, version.id) = (cbom_payloads.organization_id, cbom_payloads.version_id)
              AND version.expires_at <= statement_timestamp()
        )) WITH CHECK (false)""")
    op.execute(f"""GRANT SELECT (organization_id, version_id), UPDATE (version_id), DELETE
        ON quantumguard.cbom_payloads TO {RETENTION}""")


def downgrade() -> None:
    op.execute("DROP POLICY retention_cbom_marker ON quantumguard.cbom_versions")
    for table in ("cbom_export_grants", "cbom_sources", "cbom_payloads", "cbom_versions"):
        op.execute(f"DROP TABLE quantumguard.{table}")
