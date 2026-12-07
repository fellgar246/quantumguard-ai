"""Persist safe failure reasons from the isolated TLS lab executor."""

from alembic import op

revision = "0014_tls_executor"
down_revision = "0013_tls_jobs"


def upgrade() -> None:
    # The initial migration leaves the result constraint unnamed.
    op.execute("""DO $$ DECLARE previous_name text;
        BEGIN
            SELECT conname INTO STRICT previous_name FROM pg_constraint
            WHERE conrelid = 'quantumguard.tls_attempts'::regclass AND contype = 'c'
              AND strpos(pg_get_constraintdef(oid), 'invalid_tls_evidence') > 0;
            EXECUTE format('ALTER TABLE quantumguard.tls_attempts DROP CONSTRAINT %I', previous_name);
        END $$""")
    op.execute("""ALTER TABLE quantumguard.tls_attempts ADD CONSTRAINT tls_attempt_result
        CHECK ((status = 'completed' AND failure_code IS NULL AND evidence IS NOT NULL)
            OR (status = 'blocked' AND failure_code IS NOT NULL AND evidence IS NULL
                AND failure_code IN ('authorization_inactive', 'requester_not_permitted', 'scope_mismatch',
                                     'address_policy', 'resolution_unavailable'))
            OR (status = 'failed' AND failure_code IS NOT NULL AND evidence IS NULL
                AND failure_code IN ('invalid_tls_evidence', 'tls_executor_unavailable')))""")


def downgrade() -> None:
    op.execute("ALTER TABLE quantumguard.tls_attempts NO FORCE ROW LEVEL SECURITY")
    op.execute("""UPDATE quantumguard.tls_attempts SET failure_code = CASE
        WHEN failure_code = 'tls_executor_unavailable' THEN 'invalid_tls_evidence' ELSE 'scope_mismatch' END
        WHERE failure_code IN ('tls_executor_unavailable', 'address_policy', 'resolution_unavailable')""")
    op.execute("ALTER TABLE quantumguard.tls_attempts FORCE ROW LEVEL SECURITY")
    op.execute(
        "ALTER TABLE quantumguard.tls_attempts DROP CONSTRAINT tls_attempt_result"
    )
    op.execute("""ALTER TABLE quantumguard.tls_attempts ADD CONSTRAINT tls_attempt_result
        CHECK ((status = 'completed' AND failure_code IS NULL AND evidence IS NOT NULL)
            OR (status = 'blocked' AND failure_code IS NOT NULL AND evidence IS NULL
                AND failure_code IN ('authorization_inactive', 'requester_not_permitted', 'scope_mismatch'))
            OR (status = 'failed' AND failure_code IS NOT NULL AND evidence IS NULL
                AND failure_code = 'invalid_tls_evidence'))""")
