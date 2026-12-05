"""Persist audit deadlines and organization defaults for later artifact publishers."""

from alembic import op

revision = "0011_audit_retention"
down_revision = "0010_evidence_retention"


def upgrade() -> None:
    op.execute("""ALTER TABLE quantumguard.organizations
        ADD COLUMN audit_retention_days smallint NOT NULL DEFAULT 90 CHECK (audit_retention_days >= 0),
        ADD COLUMN artifact_retention_days smallint NOT NULL DEFAULT 30 CHECK (artifact_retention_days >= 0)""")
    op.execute(
        "ALTER TABLE quantumguard.audit_events ADD COLUMN expires_at timestamptz"
    )
    op.execute("ALTER TABLE quantumguard.audit_events NO FORCE ROW LEVEL SECURITY")
    op.execute("""UPDATE quantumguard.audit_events SET expires_at = occurred_at + make_interval(hours => (
        COALESCE((SELECT audit_retention_days FROM quantumguard.organizations
                  WHERE organizations.id = audit_events.organization_id), 90) * 24
    ))""")
    op.execute("ALTER TABLE quantumguard.audit_events FORCE ROW LEVEL SECURITY")
    op.execute("""ALTER TABLE quantumguard.audit_events ALTER COLUMN expires_at SET NOT NULL,
        ADD CHECK (expires_at >= occurred_at)""")
    op.execute("""CREATE INDEX audit_retention_deadline
        ON quantumguard.audit_events (organization_id, expires_at, id)""")
    op.execute("""DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'quantumguard_audit_policy') THEN
            CREATE ROLE quantumguard_audit_policy NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                NOINHERIT NOBYPASSRLS NOREPLICATION;
        END IF;
    END $$""")
    op.execute("GRANT USAGE ON SCHEMA quantumguard TO quantumguard_audit_policy")
    op.execute(
        """GRANT SELECT (id, audit_retention_days) ON quantumguard.organizations TO quantumguard_audit_policy"""
    )
    op.execute("""CREATE POLICY audit_policy_scope ON quantumguard.organizations
        FOR SELECT TO quantumguard_audit_policy
        USING (id = nullif(current_setting('qg.organization', true), '')::uuid)""")
    op.execute("""CREATE FUNCTION quantumguard.apply_audit_deadline()
        RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        DECLARE
            days integer := 90;
        BEGIN
            IF NEW.organization_id IS NOT NULL THEN
                SELECT organization.audit_retention_days INTO STRICT days
                FROM quantumguard.organizations AS organization WHERE organization.id = NEW.organization_id;
            END IF;
            NEW.expires_at := NEW.occurred_at + make_interval(hours => days * 24);
            RETURN NEW;
        END;
        $$""")
    op.execute("REVOKE ALL ON FUNCTION quantumguard.apply_audit_deadline() FROM PUBLIC")
    op.execute("""CREATE TRIGGER audit_event_deadline BEFORE INSERT ON quantumguard.audit_events
        FOR EACH ROW EXECUTE FUNCTION quantumguard.apply_audit_deadline()""")
    op.execute(
        "ALTER FUNCTION quantumguard.apply_audit_deadline() OWNER TO quantumguard_audit_policy"
    )
    op.execute("""CREATE POLICY retention_due_audit ON quantumguard.audit_events TO quantumguard_scan_retention
        USING (organization_id = nullif(current_setting('qg.organization', true), '')::uuid
            AND expires_at <= statement_timestamp()) WITH CHECK (false)""")
    op.execute("""GRANT SELECT (organization_id, id, expires_at), UPDATE (expires_at), DELETE
        ON quantumguard.audit_events TO quantumguard_scan_retention""")


def downgrade() -> None:
    op.execute("DROP POLICY retention_due_audit ON quantumguard.audit_events")
    op.execute("""REVOKE SELECT (organization_id, id, expires_at), UPDATE (expires_at), DELETE
        ON quantumguard.audit_events FROM quantumguard_scan_retention""")
    op.execute("DROP TRIGGER audit_event_deadline ON quantumguard.audit_events")
    op.execute("DROP FUNCTION quantumguard.apply_audit_deadline()")
    op.execute("DROP POLICY audit_policy_scope ON quantumguard.organizations")
    op.execute(
        "REVOKE SELECT (id, audit_retention_days) ON quantumguard.organizations FROM quantumguard_audit_policy"
    )
    op.execute("REVOKE USAGE ON SCHEMA quantumguard FROM quantumguard_audit_policy")
    op.execute("DROP INDEX quantumguard.audit_retention_deadline")
    op.execute("ALTER TABLE quantumguard.audit_events DROP COLUMN expires_at")
    op.execute("""ALTER TABLE quantumguard.organizations
        DROP COLUMN audit_retention_days, DROP COLUMN artifact_retention_days""")
