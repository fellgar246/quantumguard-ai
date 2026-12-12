"""Grant tenant-scoped read-only access to audit_events and provider usage ledger."""

from alembic import op

revision = "0028_audit_and_usage_reads"
down_revision = "0027_evaluation_runs"

ORG = "nullif(current_setting('qg.organization', true), '')::uuid"


def upgrade() -> None:
    op.execute(f"""
        CREATE INDEX audit_events_listing ON quantumguard.audit_events
            (organization_id, occurred_at DESC, id DESC);
        CREATE INDEX audit_events_correlation ON quantumguard.audit_events
            (organization_id, correlation_id, occurred_at DESC);

        CREATE POLICY scoped_audit_read ON quantumguard.audit_events
            FOR SELECT TO quantumguard_api
            USING (organization_id = {ORG});
        GRANT SELECT ON quantumguard.audit_events TO quantumguard_api;

        ALTER TABLE quantumguard.provider_invocations ENABLE ROW LEVEL SECURITY;
        ALTER TABLE quantumguard.provider_invocations FORCE ROW LEVEL SECURITY;
        CREATE POLICY scoped_usage_read ON quantumguard.provider_invocations
            FOR SELECT TO quantumguard_api
            USING (organization_id = {ORG});
        GRANT SELECT ON quantumguard.provider_invocations TO quantumguard_api;

        ALTER TABLE quantumguard.provider_quota_policies ENABLE ROW LEVEL SECURITY;
        ALTER TABLE quantumguard.provider_quota_policies FORCE ROW LEVEL SECURITY;
        CREATE POLICY scoped_quota_policy_read ON quantumguard.provider_quota_policies
            FOR SELECT TO quantumguard_api
            USING (organization_id = {ORG});
        GRANT SELECT ON quantumguard.provider_quota_policies TO quantumguard_api;
    """)


def downgrade() -> None:
    op.execute("""
        DROP POLICY scoped_quota_policy_read ON quantumguard.provider_quota_policies;
        REVOKE SELECT ON quantumguard.provider_quota_policies FROM quantumguard_api;
        ALTER TABLE quantumguard.provider_quota_policies NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE quantumguard.provider_quota_policies DISABLE ROW LEVEL SECURITY;

        DROP POLICY scoped_usage_read ON quantumguard.provider_invocations;
        REVOKE SELECT ON quantumguard.provider_invocations FROM quantumguard_api;
        ALTER TABLE quantumguard.provider_invocations NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE quantumguard.provider_invocations DISABLE ROW LEVEL SECURITY;

        DROP POLICY scoped_audit_read ON quantumguard.audit_events;
        REVOKE SELECT ON quantumguard.audit_events FROM quantumguard_api;
        DROP INDEX quantumguard.audit_events_correlation;
        DROP INDEX quantumguard.audit_events_listing;
    """)
