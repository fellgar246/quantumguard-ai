"""Pin readiness measurements to immutable assessments and index app history."""

from alembic import op

revision = "0016_readiness_history"
down_revision = "0015_risk_assessments"


def upgrade() -> None:
    op.execute("""
        ALTER TABLE quantumguard.risk_assessments ADD COLUMN readiness_measurement jsonb
        CHECK (readiness_measurement IS NULL OR (
            jsonb_typeof(readiness_measurement) = 'object'
            AND (readiness_measurement ->> 'schema_version') IS NOT DISTINCT FROM '1'
            AND octet_length(readiness_measurement::text) <= 8192
        ))
    """)
    op.execute("""
        CREATE INDEX risk_assessment_application_history
        ON quantumguard.risk_assessments (organization_id, application_id, created_at DESC, id DESC)
    """)


def downgrade() -> None:
    op.execute("DROP INDEX quantumguard.risk_assessment_application_history")
    op.execute(
        "ALTER TABLE quantumguard.risk_assessments DROP COLUMN readiness_measurement"
    )
