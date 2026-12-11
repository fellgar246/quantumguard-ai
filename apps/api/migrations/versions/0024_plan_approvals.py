"""Record approval requests and append-only decision, revocation and claim facts."""

from alembic import op

revision = "0024_plan_approvals"
down_revision = "0023_migration_plans"

ORGANIZATION = "NULLIF(current_setting('qg.organization', true), '')::uuid"
USER = "NULLIF(current_setting('qg.user', true), '')::uuid"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE quantumguard.approval_requests (
            organization_id uuid NOT NULL,
            id uuid NOT NULL,
            plan_id uuid NOT NULL,
            revision integer NOT NULL,
            source_run_id uuid NOT NULL,
            plan_hash text NOT NULL,
            application_id uuid NOT NULL,
            repository_id uuid,
            snapshot text NOT NULL,
            validation_sha256 text NOT NULL,
            binding bytea NOT NULL CHECK (octet_length(binding) BETWEEN 1 AND 65536),
            binding_sha256 text NOT NULL
                CHECK (binding_sha256 = 'sha256:' || encode(sha256(binding), 'hex')),
            reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 1000),
            requested_by uuid NOT NULL,
            requested_at timestamptz NOT NULL,
            expires_at timestamptz NOT NULL,
            CHECK (expires_at >= requested_at + interval '1 hour'
                AND expires_at <= requested_at + interval '72 hours'),
            PRIMARY KEY (organization_id, id),
            UNIQUE (organization_id, id, binding_sha256),
            FOREIGN KEY (organization_id, plan_id, revision, source_run_id, plan_hash)
                REFERENCES quantumguard.migration_plan_revisions
                    (organization_id, plan_id, revision, source_run_id, plan_hash),
            FOREIGN KEY (organization_id, plan_id, revision, validation_sha256)
                REFERENCES quantumguard.migration_plan_validations
                    (organization_id, plan_id, revision, input_sha256),
            FOREIGN KEY (organization_id, application_id)
                REFERENCES quantumguard.applications (organization_id, id),
            FOREIGN KEY (organization_id, application_id, repository_id)
                REFERENCES quantumguard.repositories (organization_id, application_id, id),
            FOREIGN KEY (organization_id, requested_by)
                REFERENCES quantumguard.memberships (organization_id, user_id)
        );
        CREATE INDEX approval_queue ON quantumguard.approval_requests
            (organization_id, requested_at DESC, id DESC);
        CREATE INDEX approval_plan ON quantumguard.approval_requests
            (organization_id, plan_id, expires_at);

        CREATE TABLE quantumguard.approval_events (
            organization_id uuid NOT NULL,
            approval_id uuid NOT NULL,
            kind text NOT NULL CHECK (kind IN ('approved', 'rejected', 'revoked', 'claimed')),
            binding_sha256 text NOT NULL,
            actor_id uuid NOT NULL,
            reason text CHECK (char_length(reason) BETWEEN 1 AND 1000),
            occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            CHECK ((kind = 'claimed') = (reason IS NULL)),
            PRIMARY KEY (organization_id, approval_id, kind),
            FOREIGN KEY (organization_id, approval_id, binding_sha256)
                REFERENCES quantumguard.approval_requests (organization_id, id, binding_sha256),
            FOREIGN KEY (organization_id, actor_id)
                REFERENCES quantumguard.memberships (organization_id, user_id)
        );
        CREATE UNIQUE INDEX approval_single_decision ON quantumguard.approval_events
            (organization_id, approval_id) WHERE kind IN ('approved', 'rejected');

        CREATE FUNCTION quantumguard.reject_approval_mutation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'Approval records are append-only.' USING ERRCODE = '55000';
        END $$;
    """)
    # Each insert serializes on the same advisory key the API takes before its own
    # checks, then rechecks the lifecycle so a missed application check fails closed.
    # The checks run as the owner so revisions hidden from a reviewer still count.
    op.execute("""
        CREATE FUNCTION quantumguard.check_approval_request() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
            PERFORM pg_advisory_xact_lock(hashtextextended(
                'approval-plan:' || NEW.organization_id || ':' || NEW.plan_id, 0));
            IF NEW.requested_at > clock_timestamp()
                OR NEW.requested_at < clock_timestamp() - interval '5 minutes' THEN
                RAISE EXCEPTION 'The request time is not current.' USING ERRCODE = '22007';
            END IF;
            IF EXISTS (
                SELECT 1 FROM quantumguard.migration_plan_revisions AS later
                WHERE later.organization_id = NEW.organization_id
                  AND later.plan_id = NEW.plan_id AND later.revision > NEW.revision
            ) THEN
                RAISE EXCEPTION 'Only the latest plan revision can be requested.'
                    USING ERRCODE = '55000';
            END IF;
            IF EXISTS (
                SELECT 1 FROM quantumguard.approval_requests AS active_request
                WHERE active_request.organization_id = NEW.organization_id
                  AND active_request.plan_id = NEW.plan_id AND active_request.expires_at > clock_timestamp()
                  AND NOT EXISTS (
                      SELECT 1 FROM quantumguard.approval_events AS closed
                      WHERE (closed.organization_id, closed.approval_id) = (active_request.organization_id, active_request.id)
                        AND closed.kind IN ('rejected', 'revoked'))
            ) THEN
                RAISE EXCEPTION 'An approval request is already open for this plan.'
                    USING ERRCODE = '55000';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM quantumguard.memberships AS membership
                WHERE membership.organization_id = NEW.organization_id
                  AND membership.user_id = NEW.requested_by AND membership.active
                  AND membership.role IN ('admin', 'analyst')
            ) THEN
                RAISE EXCEPTION 'The requester is not eligible.' USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END $$;

        CREATE FUNCTION quantumguard.check_approval_event() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            request quantumguard.approval_requests%ROWTYPE;
            actor_role text;
        BEGIN
            PERFORM pg_advisory_xact_lock(hashtextextended(
                'approval:' || NEW.organization_id || ':' || NEW.approval_id, 0));
            NEW.occurred_at := clock_timestamp();
            SELECT * INTO request FROM quantumguard.approval_requests
            WHERE organization_id = NEW.organization_id AND id = NEW.approval_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'The approval request is unavailable.' USING ERRCODE = '23503';
            END IF;
            SELECT membership.role INTO actor_role FROM quantumguard.memberships AS membership
            WHERE membership.organization_id = NEW.organization_id
              AND membership.user_id = NEW.actor_id AND membership.active;
            IF EXISTS (
                SELECT 1 FROM quantumguard.approval_events AS closed
                WHERE (closed.organization_id, closed.approval_id) = (NEW.organization_id, NEW.approval_id)
                  AND closed.kind IN ('rejected', 'revoked')
            ) OR NEW.occurred_at >= request.expires_at THEN
                RAISE EXCEPTION 'The approval is no longer open.' USING ERRCODE = '55000';
            END IF;
            IF NEW.kind IN ('approved', 'rejected') THEN
                IF NEW.actor_id = request.requested_by OR actor_role IS DISTINCT FROM 'admin' THEN
                    RAISE EXCEPTION 'The reviewer is not eligible.' USING ERRCODE = '42501';
                END IF;
            ELSIF NEW.kind = 'revoked' THEN
                IF actor_role IS DISTINCT FROM 'admin'
                    AND NOT (NEW.actor_id = request.requested_by AND actor_role = 'analyst') THEN
                    RAISE EXCEPTION 'The actor cannot revoke this approval.' USING ERRCODE = '42501';
                END IF;
            ELSE
                IF actor_role IS NULL OR actor_role NOT IN ('admin', 'analyst') THEN
                    RAISE EXCEPTION 'The actor cannot claim this approval.' USING ERRCODE = '42501';
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM quantumguard.approval_events AS decided
                    WHERE (decided.organization_id, decided.approval_id) = (NEW.organization_id, NEW.approval_id)
                      AND decided.kind = 'approved'
                ) THEN
                    RAISE EXCEPTION 'Only an approved request can be claimed.' USING ERRCODE = '55000';
                END IF;
            END IF;
            IF NEW.kind IN ('approved', 'claimed') AND (
                EXISTS (
                    SELECT 1 FROM quantumguard.migration_plan_revisions AS later
                    WHERE later.organization_id = request.organization_id
                      AND later.plan_id = request.plan_id AND later.revision > request.revision
                ) OR (request.repository_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM quantumguard.authorizations AS grant_row
                    WHERE grant_row.organization_id = request.organization_id
                      AND grant_row.application_id = request.application_id
                      AND grant_row.repository_id = request.repository_id
                      AND grant_row.snapshot = request.snapshot
                      AND grant_row.revoked_at IS NULL AND grant_row.expires_at > NEW.occurred_at
                ))
            ) THEN
                RAISE EXCEPTION 'The approval binding is stale.' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END $$;

        CREATE TRIGGER approval_request_lifecycle BEFORE INSERT ON quantumguard.approval_requests
            FOR EACH ROW EXECUTE FUNCTION quantumguard.check_approval_request();
        CREATE TRIGGER approval_event_lifecycle BEFORE INSERT ON quantumguard.approval_events
            FOR EACH ROW EXECUTE FUNCTION quantumguard.check_approval_event();
    """)
    for table in ("approval_requests", "approval_events"):
        op.execute(f"""
            ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY;
            GRANT SELECT ON quantumguard.{table} TO quantumguard_api;
            CREATE TRIGGER approval_append_only
                BEFORE UPDATE OR DELETE OR TRUNCATE ON quantumguard.{table}
                FOR EACH STATEMENT EXECUTE FUNCTION quantumguard.reject_approval_mutation();
        """)
    op.execute(f"""
        GRANT INSERT (organization_id, id, plan_id, revision, source_run_id, plan_hash,
            application_id, repository_id, snapshot, validation_sha256, binding,
            binding_sha256, reason, requested_by, requested_at, expires_at)
            ON quantumguard.approval_requests TO quantumguard_api;
        GRANT INSERT (organization_id, approval_id, kind, binding_sha256, actor_id, reason)
            ON quantumguard.approval_events TO quantumguard_api;
        CREATE POLICY approval_request_owner ON quantumguard.approval_requests TO quantumguard_api
            USING (organization_id = {ORGANIZATION})
            WITH CHECK (organization_id = {ORGANIZATION} AND requested_by = {USER});
        CREATE POLICY approval_event_owner ON quantumguard.approval_events TO quantumguard_api
            USING (organization_id = {ORGANIZATION})
            WITH CHECK (organization_id = {ORGANIZATION} AND actor_id = {USER});
    """)
    # Plans stay private to the actor of their source run. A reviewer may read only
    # revisions bound by a request, and only a summary of the plan's later state.
    op.execute("""
        CREATE POLICY migration_plan_approval_review ON quantumguard.migration_plan_revisions
        FOR SELECT TO quantumguard_api
        USING (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid AND EXISTS (
            SELECT 1 FROM quantumguard.approval_requests AS bound
            WHERE (bound.organization_id, bound.plan_id, bound.revision) =
                (migration_plan_revisions.organization_id, migration_plan_revisions.plan_id,
                 migration_plan_revisions.revision)
        ) AND EXISTS (
            SELECT 1 FROM quantumguard.memberships AS reviewer
            WHERE reviewer.organization_id = migration_plan_revisions.organization_id
              AND reviewer.user_id = NULLIF(current_setting('qg.user', true), '')::uuid AND reviewer.active
              AND reviewer.role IN ('admin', 'analyst')
        ));

        CREATE FUNCTION quantumguard.approval_plan_state(query_plan uuid, query_run uuid)
        RETURNS TABLE (latest_revision integer, checkpoint_revision integer)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT
                (SELECT max(plan.revision) FROM quantumguard.migration_plan_revisions AS plan
                 WHERE plan.organization_id = s.organization_id AND plan.plan_id = query_plan),
                (SELECT run.revision FROM quantumguard.agent_runs AS run
                 WHERE run.organization_id = s.organization_id AND run.id = query_run)
            FROM quantumguard.sessions AS s
            JOIN quantumguard.memberships AS m USING (organization_id, user_id)
            WHERE s.token_digest = current_setting('qg.token', true)
              AND s.user_id = NULLIF(current_setting('qg.user', true), '')::uuid
              AND s.organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid
              AND s.revoked_at IS NULL AND m.active AND m.role IN ('admin', 'analyst')
              AND s.expires_at > statement_timestamp() AND s.idle_until > statement_timestamp()
              AND EXISTS (
                  SELECT 1 FROM quantumguard.approval_requests AS bound
                  WHERE bound.organization_id = s.organization_id
                    AND bound.plan_id = query_plan AND bound.source_run_id = query_run)
        $$;
        REVOKE ALL ON FUNCTION quantumguard.approval_plan_state(uuid, uuid) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION quantumguard.approval_plan_state(uuid, uuid) TO quantumguard_api;
        REVOKE ALL ON FUNCTION quantumguard.check_approval_request() FROM PUBLIC;
        REVOKE ALL ON FUNCTION quantumguard.check_approval_event() FROM PUBLIC;
    """)


def downgrade() -> None:
    op.execute("""
        DROP FUNCTION quantumguard.approval_plan_state(uuid, uuid);
        DROP POLICY migration_plan_approval_review ON quantumguard.migration_plan_revisions;
        DROP TABLE quantumguard.approval_events, quantumguard.approval_requests;
        DROP FUNCTION quantumguard.check_approval_event();
        DROP FUNCTION quantumguard.check_approval_request();
        DROP FUNCTION quantumguard.reject_approval_mutation();
    """)
