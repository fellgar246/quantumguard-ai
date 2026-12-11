"""Record approval-bound lab remediations and their append-only outcome facts."""

from alembic import op

revision = "0025_lab_remediations"
down_revision = "0024_plan_approvals"

DIGEST = "~ '^sha256:[0-9a-f]{64}$'"


def upgrade() -> None:
    op.execute(f"""
        CREATE TABLE quantumguard.remediations (
            organization_id uuid NOT NULL,
            id uuid NOT NULL,
            approval_id uuid NOT NULL,
            binding_sha256 text NOT NULL,
            plan_id uuid NOT NULL,
            revision integer NOT NULL,
            plan_hash text NOT NULL,
            application_id uuid NOT NULL,
            repository_id uuid NOT NULL,
            base_snapshot text NOT NULL,
            template_id text NOT NULL CHECK (template_id ~ '^[a-z0-9][a-z0-9-]{{0,63}}$'),
            template_version text NOT NULL CHECK (template_version ~ '^[0-9]+\\.[0-9]+\\.[0-9]+$'),
            requested_by uuid NOT NULL,
            requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (organization_id, id),
            UNIQUE (organization_id, approval_id),
            FOREIGN KEY (organization_id, approval_id, binding_sha256)
                REFERENCES quantumguard.approval_requests (organization_id, id, binding_sha256),
            FOREIGN KEY (organization_id, application_id, repository_id)
                REFERENCES quantumguard.repositories (organization_id, application_id, id),
            FOREIGN KEY (organization_id, requested_by)
                REFERENCES quantumguard.memberships (organization_id, user_id)
        );
        CREATE INDEX remediation_queue ON quantumguard.remediations
            (organization_id, requested_at DESC, id DESC);

        CREATE TABLE quantumguard.remediation_events (
            organization_id uuid NOT NULL,
            remediation_id uuid NOT NULL,
            kind text NOT NULL CHECK (kind IN
                ('denied', 'patched', 'checked', 'rescan_requested', 'reassessed')),
            actor_id uuid NOT NULL,
            code text CHECK (code ~ '^[a-z][a-z_]{{0,63}}$'),
            patch bytea CHECK (octet_length(patch) BETWEEN 1 AND 262144),
            patch_sha256 text CHECK (patch_sha256 {DIGEST}),
            identity_sha256 text CHECK (identity_sha256 {DIGEST}),
            result_snapshot text CHECK (result_snapshot {DIGEST}),
            changed_paths jsonb CHECK (jsonb_typeof(changed_paths) = 'array'),
            authorization_id uuid,
            test_id text CHECK (test_id ~ '^[a-z0-9][a-z0-9-]{{0,63}}$'),
            test_status text CHECK (test_status IN ('passed', 'failed')),
            scan_id uuid,
            from_version_id uuid,
            to_version_id uuid,
            summary jsonb CHECK (jsonb_typeof(summary) = 'object'),
            occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (organization_id, remediation_id, kind),
            CHECK ((kind = 'denied') = (code IS NOT NULL AND patch IS NULL AND test_id IS NULL)),
            CHECK ((kind = 'patched') = (patch IS NOT NULL AND patch_sha256 IS NOT NULL
                AND identity_sha256 IS NOT NULL AND result_snapshot IS NOT NULL
                AND changed_paths IS NOT NULL AND authorization_id IS NOT NULL)),
            CHECK ((kind = 'checked') = (test_id IS NOT NULL AND test_status IS NOT NULL)),
            CHECK (kind <> 'checked' OR code IS NULL OR test_status = 'failed'),
            CHECK ((kind = 'rescan_requested') = (scan_id IS NOT NULL)),
            CHECK ((kind = 'reassessed') = (from_version_id IS NOT NULL
                AND to_version_id IS NOT NULL AND summary IS NOT NULL)),
            CHECK (patch IS NULL OR patch_sha256 = 'sha256:' || encode(sha256(patch), 'hex')),
            FOREIGN KEY (organization_id, remediation_id)
                REFERENCES quantumguard.remediations (organization_id, id),
            FOREIGN KEY (organization_id, actor_id)
                REFERENCES quantumguard.memberships (organization_id, user_id),
            FOREIGN KEY (organization_id, scan_id)
                REFERENCES quantumguard.scan_jobs (organization_id, id)
        );

        CREATE FUNCTION quantumguard.reject_remediation_mutation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'Remediation records are append-only.' USING ERRCODE = '55000';
        END $$;
    """)
    # The triggers take the API's advisory locks in the same order (approval, then
    # remediation) and repeat the binding checks as the owner, so an insert that
    # skipped an application check fails closed.
    op.execute("""
        CREATE FUNCTION quantumguard.approval_effect_allowed(
            query_organization uuid, query_approval uuid, query_actor uuid, checked_at timestamptz)
        RETURNS boolean
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT EXISTS (
                SELECT 1 FROM quantumguard.approval_requests AS request
                JOIN quantumguard.approval_events AS approved
                    ON (approved.organization_id, approved.approval_id, approved.kind)
                        = (request.organization_id, request.id, 'approved')
                JOIN quantumguard.approval_events AS claim
                    ON (claim.organization_id, claim.approval_id, claim.kind)
                        = (request.organization_id, request.id, 'claimed')
                JOIN quantumguard.memberships AS operator
                    ON (operator.organization_id, operator.user_id)
                        = (request.organization_id, query_actor)
                WHERE request.organization_id = query_organization AND request.id = query_approval
                  AND operator.active AND operator.role IN ('admin', 'analyst')
                  AND checked_at < request.expires_at
                  AND NOT EXISTS (
                      SELECT 1 FROM quantumguard.approval_events AS closed
                      WHERE (closed.organization_id, closed.approval_id) = (request.organization_id, request.id)
                        AND closed.kind IN ('rejected', 'revoked'))
                  AND NOT EXISTS (
                      SELECT 1 FROM quantumguard.migration_plan_revisions AS later
                      WHERE later.organization_id = request.organization_id
                        AND later.plan_id = request.plan_id AND later.revision > request.revision)
                  AND EXISTS (
                      SELECT 1 FROM quantumguard.authorizations AS grant_row
                      WHERE grant_row.organization_id = request.organization_id
                        AND grant_row.application_id = request.application_id
                        AND grant_row.repository_id = request.repository_id
                        AND grant_row.snapshot = request.snapshot
                        AND grant_row.revoked_at IS NULL AND grant_row.expires_at > checked_at)
            )
        $$;

        CREATE FUNCTION quantumguard.check_remediation() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            request quantumguard.approval_requests%ROWTYPE;
        BEGIN
            PERFORM pg_advisory_xact_lock(hashtextextended(
                'approval:' || NEW.organization_id || ':' || NEW.approval_id, 0));
            NEW.requested_at := clock_timestamp();
            SELECT * INTO request FROM quantumguard.approval_requests
            WHERE organization_id = NEW.organization_id AND id = NEW.approval_id;
            IF NOT FOUND OR (NEW.binding_sha256, NEW.plan_id, NEW.revision, NEW.plan_hash,
                    NEW.application_id, NEW.repository_id, NEW.base_snapshot)
                IS DISTINCT FROM (request.binding_sha256, request.plan_id, request.revision,
                    request.plan_hash, request.application_id, request.repository_id, request.snapshot)
            THEN
                RAISE EXCEPTION 'The remediation differs from its approval binding.'
                    USING ERRCODE = '23514';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM quantumguard.approval_events AS claim
                WHERE (claim.organization_id, claim.approval_id, claim.kind)
                    = (NEW.organization_id, NEW.approval_id, 'claimed')
                  AND claim.actor_id = NEW.requested_by
            ) OR NOT quantumguard.approval_effect_allowed(
                NEW.organization_id, NEW.approval_id, NEW.requested_by, NEW.requested_at)
            THEN
                RAISE EXCEPTION 'The approval cannot start this remediation.' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END $$;

        CREATE FUNCTION quantumguard.check_remediation_event() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            remediation quantumguard.remediations%ROWTYPE;
            recorded text[];
        BEGIN
            SELECT * INTO remediation FROM quantumguard.remediations
            WHERE organization_id = NEW.organization_id AND id = NEW.remediation_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'The remediation is unavailable.' USING ERRCODE = '23503';
            END IF;
            PERFORM pg_advisory_xact_lock(hashtextextended(
                'approval:' || NEW.organization_id || ':' || remediation.approval_id, 0));
            PERFORM pg_advisory_xact_lock(hashtextextended(
                'remediation:' || NEW.organization_id || ':' || NEW.remediation_id, 0));
            NEW.occurred_at := clock_timestamp();
            SELECT coalesce(array_agg(event.kind), '{}') INTO recorded
            FROM quantumguard.remediation_events AS event
            WHERE (event.organization_id, event.remediation_id)
                = (NEW.organization_id, NEW.remediation_id);
            IF NOT EXISTS (
                SELECT 1 FROM quantumguard.memberships AS actor
                WHERE (actor.organization_id, actor.user_id) = (NEW.organization_id, NEW.actor_id)
                  AND actor.active AND actor.role IN ('admin', 'analyst')
            ) THEN
                RAISE EXCEPTION 'The actor cannot record remediation facts.' USING ERRCODE = '42501';
            END IF;
            IF NEW.kind IN ('denied', 'patched') THEN
                IF 'denied' = ANY (recorded) OR 'patched' = ANY (recorded) THEN
                    RAISE EXCEPTION 'The remediation outcome is already recorded.' USING ERRCODE = '55000';
                END IF;
                IF NEW.actor_id <> remediation.requested_by THEN
                    RAISE EXCEPTION 'Only the operator can execute the remediation.' USING ERRCODE = '42501';
                END IF;
            ELSIF NOT ('patched' = ANY (recorded)) THEN
                RAISE EXCEPTION 'The remediation has no patch.' USING ERRCODE = '55000';
            END IF;
            IF NEW.kind = 'patched' AND (
                NOT quantumguard.approval_effect_allowed(
                    NEW.organization_id, remediation.approval_id, NEW.actor_id, NEW.occurred_at)
                OR NOT EXISTS (
                    SELECT 1 FROM quantumguard.authorizations AS grant_row
                    WHERE grant_row.organization_id = NEW.organization_id
                      AND grant_row.id = NEW.authorization_id
                      AND grant_row.application_id = remediation.application_id
                      AND grant_row.repository_id = remediation.repository_id
                      AND grant_row.snapshot = NEW.result_snapshot
                      AND grant_row.revoked_at IS NULL)
            ) THEN
                RAISE EXCEPTION 'The approval no longer permits this effect.' USING ERRCODE = '55000';
            END IF;
            IF NEW.kind = 'rescan_requested' AND (
                NOT EXISTS (
                    SELECT 1 FROM quantumguard.remediation_events AS checked
                    WHERE (checked.organization_id, checked.remediation_id, checked.kind)
                        = (NEW.organization_id, NEW.remediation_id, 'checked')
                      AND checked.test_status = 'passed')
                OR NOT EXISTS (
                    SELECT 1 FROM quantumguard.scan_jobs AS scan
                    JOIN quantumguard.remediation_events AS patched
                        ON (patched.organization_id, patched.remediation_id, patched.kind)
                            = (NEW.organization_id, NEW.remediation_id, 'patched')
                    WHERE scan.organization_id = NEW.organization_id AND scan.id = NEW.scan_id
                      AND scan.authorization_id = patched.authorization_id)
            ) THEN
                RAISE EXCEPTION 'The rescan does not match a passed check.' USING ERRCODE = '55000';
            END IF;
            IF NEW.kind = 'reassessed' AND NOT ('rescan_requested' = ANY (recorded)) THEN
                RAISE EXCEPTION 'The remediation has no rescan.' USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END $$;

        CREATE TRIGGER remediation_lifecycle BEFORE INSERT ON quantumguard.remediations
            FOR EACH ROW EXECUTE FUNCTION quantumguard.check_remediation();
        CREATE TRIGGER remediation_event_lifecycle BEFORE INSERT ON quantumguard.remediation_events
            FOR EACH ROW EXECUTE FUNCTION quantumguard.check_remediation_event();
        REVOKE ALL ON FUNCTION quantumguard.approval_effect_allowed(uuid, uuid, uuid, timestamptz)
            FROM PUBLIC;
        REVOKE ALL ON FUNCTION quantumguard.check_remediation() FROM PUBLIC;
        REVOKE ALL ON FUNCTION quantumguard.check_remediation_event() FROM PUBLIC;
    """)
    for table in ("remediations", "remediation_events"):
        op.execute(f"""
            ALTER TABLE quantumguard.{table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY;
            GRANT SELECT ON quantumguard.{table} TO quantumguard_api;
            CREATE TRIGGER remediation_append_only
                BEFORE UPDATE OR DELETE OR TRUNCATE ON quantumguard.{table}
                FOR EACH STATEMENT EXECUTE FUNCTION quantumguard.reject_remediation_mutation();
        """)
    op.execute("""
        GRANT INSERT (organization_id, id, approval_id, binding_sha256, plan_id, revision,
            plan_hash, application_id, repository_id, base_snapshot, template_id,
            template_version, requested_by)
            ON quantumguard.remediations TO quantumguard_api;
        GRANT INSERT (organization_id, remediation_id, kind, actor_id, code, patch,
            patch_sha256, identity_sha256, result_snapshot, changed_paths, authorization_id,
            test_id, test_status, scan_id, from_version_id, to_version_id, summary)
            ON quantumguard.remediation_events TO quantumguard_api;
        CREATE POLICY remediation_owner ON quantumguard.remediations TO quantumguard_api
            USING (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid)
            WITH CHECK (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid
                AND requested_by = NULLIF(current_setting('qg.user', true), '')::uuid);
        CREATE POLICY remediation_event_owner ON quantumguard.remediation_events TO quantumguard_api
            USING (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid)
            WITH CHECK (organization_id = NULLIF(current_setting('qg.organization', true), '')::uuid
                AND actor_id = NULLIF(current_setting('qg.user', true), '')::uuid);
    """)


def downgrade() -> None:
    op.execute("""
        DROP TABLE quantumguard.remediation_events, quantumguard.remediations;
        DROP FUNCTION quantumguard.check_remediation_event();
        DROP FUNCTION quantumguard.check_remediation();
        DROP FUNCTION quantumguard.approval_effect_allowed(uuid, uuid, uuid, timestamptz);
        DROP FUNCTION quantumguard.reject_remediation_mutation();
    """)
