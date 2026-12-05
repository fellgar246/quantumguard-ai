"""Authorize bounded scan cancellation without granting the API job write access."""

from alembic import op

revision = "0008_scan_cancellation"
down_revision = "0007_scan_status"

ORGANIZATION = "nullif(current_setting('qg.organization', true), '')::uuid"
ACTOR = "nullif(current_setting('qg.user', true), '')::uuid"


def upgrade() -> None:
    op.execute("""DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'quantumguard_scan_cancel') THEN
            CREATE ROLE quantumguard_scan_cancel NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                NOINHERIT NOBYPASSRLS NOREPLICATION;
        END IF;
    END $$""")
    op.execute("GRANT USAGE ON SCHEMA quantumguard TO quantumguard_scan_cancel")
    op.execute(f"""CREATE POLICY scan_cancel_membership ON quantumguard.memberships
        FOR SELECT TO quantumguard_scan_cancel
        USING (organization_id = {ORGANIZATION} AND user_id = {ACTOR} AND active)""")
    op.execute("""GRANT SELECT (organization_id, user_id, role, active)
        ON quantumguard.memberships TO quantumguard_scan_cancel""")
    op.execute(f"""CREATE POLICY scan_cancel_jobs ON quantumguard.scan_jobs
        TO quantumguard_scan_cancel
        USING (organization_id = {ORGANIZATION})
        WITH CHECK (organization_id = {ORGANIZATION} AND cancel_requested_by = {ACTOR}
            AND status IN ('running', 'cancelled'))""")
    op.execute("""GRANT SELECT (organization_id, id, status, requested_by, cancel_requested_at, correlation_id),
        UPDATE (status, cancel_requested_at, cancel_requested_by, finished_at)
        ON quantumguard.scan_jobs TO quantumguard_scan_cancel""")
    op.execute(f"""CREATE POLICY scan_cancel_runs ON quantumguard.scan_runs
        FOR INSERT TO quantumguard_scan_cancel
        WITH CHECK (organization_id = {ORGANIZATION} AND status = 'cancelled' AND attempt_number IS NULL)""")
    op.execute("""GRANT INSERT (organization_id, scan_id, status, finished_at)
        ON quantumguard.scan_runs TO quantumguard_scan_cancel""")
    op.execute(f"""CREATE POLICY scan_cancel_events ON quantumguard.scan_outbox
        FOR INSERT TO quantumguard_scan_cancel
        WITH CHECK (organization_id = {ORGANIZATION} AND event_type = 'scan.completed' AND status = 'cancelled')""")
    op.execute("""GRANT INSERT (organization_id, event_type, aggregate_id, correlation_id, occurred_at, status)
        ON quantumguard.scan_outbox TO quantumguard_scan_cancel""")

    op.execute("""CREATE FUNCTION quantumguard.request_scan_cancellation(scan_id uuid)
        RETURNS TABLE (result text, changed boolean)
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
        AS $$
        DECLARE
            tenant uuid := nullif(current_setting('qg.organization', true), '')::uuid;
            actor uuid := nullif(current_setting('qg.user', true), '')::uuid;
            actor_role text;
            job record;
            requested_at timestamptz;
        BEGIN
            SELECT member.role INTO actor_role FROM quantumguard.memberships AS member
            WHERE member.organization_id = tenant AND member.user_id = actor AND member.active;
            IF actor_role IS NULL OR actor_role NOT IN ('admin', 'analyst') THEN
                RETURN QUERY SELECT 'forbidden', false;
                RETURN;
            END IF;

            SELECT candidate.status, candidate.requested_by, candidate.cancel_requested_at,
                candidate.correlation_id INTO job
            FROM quantumguard.scan_jobs AS candidate
            WHERE candidate.organization_id = tenant AND candidate.id = scan_id
            FOR UPDATE;
            IF NOT FOUND THEN
                RETURN QUERY SELECT 'not_found', false;
            ELSIF actor_role = 'analyst' AND job.requested_by <> actor THEN
                RETURN QUERY SELECT 'forbidden', false;
            ELSIF job.status = 'cancelled' OR (job.status = 'running' AND job.cancel_requested_at IS NOT NULL) THEN
                RETURN QUERY SELECT job.status, false;
            ELSIF job.status = 'running' THEN
                UPDATE quantumguard.scan_jobs
                SET cancel_requested_at = clock_timestamp(), cancel_requested_by = actor
                WHERE organization_id = tenant AND id = scan_id;
                RETURN QUERY SELECT 'running', true;
            ELSIF job.status = 'queued' THEN
                requested_at := clock_timestamp();
                UPDATE quantumguard.scan_jobs SET status = 'cancelled', finished_at = requested_at,
                    cancel_requested_at = requested_at, cancel_requested_by = actor
                WHERE organization_id = tenant AND id = scan_id;
                INSERT INTO quantumguard.scan_runs (organization_id, scan_id, status, finished_at)
                VALUES (tenant, scan_id, 'cancelled', requested_at);
                INSERT INTO quantumguard.scan_outbox
                    (organization_id, event_type, aggregate_id, correlation_id, occurred_at, status)
                VALUES (tenant, 'scan.completed', scan_id, job.correlation_id, requested_at, 'cancelled');
                RETURN QUERY SELECT 'cancelled', true;
            ELSE
                RETURN QUERY SELECT 'terminal', false;
            END IF;
        END;
        $$""")
    op.execute(
        """REVOKE ALL ON FUNCTION quantumguard.request_scan_cancellation(uuid) FROM PUBLIC"""
    )
    op.execute(
        """GRANT EXECUTE ON FUNCTION quantumguard.request_scan_cancellation(uuid) TO quantumguard_api"""
    )
    op.execute(
        """ALTER FUNCTION quantumguard.request_scan_cancellation(uuid) OWNER TO quantumguard_scan_cancel"""
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION quantumguard.request_scan_cancellation(uuid)")
    op.execute("DROP POLICY scan_cancel_events ON quantumguard.scan_outbox")
    op.execute("""REVOKE INSERT (organization_id, event_type, aggregate_id, correlation_id, occurred_at, status)
        ON quantumguard.scan_outbox FROM quantumguard_scan_cancel""")
    op.execute("DROP POLICY scan_cancel_runs ON quantumguard.scan_runs")
    op.execute("""REVOKE INSERT (organization_id, scan_id, status, finished_at)
        ON quantumguard.scan_runs FROM quantumguard_scan_cancel""")
    op.execute("DROP POLICY scan_cancel_jobs ON quantumguard.scan_jobs")
    op.execute("""REVOKE SELECT (organization_id, id, status, requested_by, cancel_requested_at, correlation_id),
        UPDATE (status, cancel_requested_at, cancel_requested_by, finished_at)
        ON quantumguard.scan_jobs FROM quantumguard_scan_cancel""")
    op.execute("DROP POLICY scan_cancel_membership ON quantumguard.memberships")
    op.execute("""REVOKE SELECT (organization_id, user_id, role, active)
        ON quantumguard.memberships FROM quantumguard_scan_cancel""")
    op.execute("REVOKE USAGE ON SCHEMA quantumguard FROM quantumguard_scan_cancel")
