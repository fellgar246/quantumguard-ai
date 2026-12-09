"""Reserve and account for provider usage in both quota scopes."""

from alembic import op

revision = "0020_provider_quota"
down_revision = "0019_knowledge_retrieval"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE quantumguard.provider_quota_policies (
            organization_id uuid REFERENCES quantumguard.organizations (id) ON DELETE CASCADE,
            daily_calls bigint NOT NULL CHECK (daily_calls >= 0),
            daily_tokens bigint NOT NULL CHECK (daily_tokens >= 0),
            monthly_cost_microusd bigint NOT NULL CHECK (monthly_cost_microusd >= 0),
            UNIQUE NULLS NOT DISTINCT (organization_id)
        );

        CREATE TABLE quantumguard.provider_invocations (
            reservation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            organization_id uuid NOT NULL REFERENCES quantumguard.organizations (id),
            request_id uuid NOT NULL,
            provider text NOT NULL CHECK (provider IN ('mock', 'bedrock')),
            model_id text NOT NULL CHECK (model_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$'),
            reserved_at timestamptz NOT NULL,
            reserved_input_tokens bigint NOT NULL CHECK (reserved_input_tokens >= 0),
            reserved_output_tokens integer NOT NULL CHECK (reserved_output_tokens BETWEEN 1 AND 2000),
            reserved_cost_microusd bigint NOT NULL CHECK (
                reserved_cost_microusd >= 0 AND (provider <> 'mock' OR reserved_cost_microusd = 0)
            ),
            settled_at timestamptz,
            usage_kind text CHECK (usage_kind IN ('simulated', 'reported', 'unknown', 'not_invoked')),
            input_tokens bigint CHECK (input_tokens >= 0),
            output_tokens bigint CHECK (output_tokens >= 0),
            estimated_cost_microusd bigint CHECK (estimated_cost_microusd >= 0),
            UNIQUE (organization_id, request_id),
            CHECK ((settled_at IS NULL) = (usage_kind IS NULL)),
            CHECK (
                CASE usage_kind
                    WHEN 'simulated' THEN provider = 'mock' AND input_tokens IS NOT NULL
                        AND output_tokens IS NOT NULL AND estimated_cost_microusd IS NOT DISTINCT FROM 0
                    WHEN 'reported' THEN provider = 'bedrock' AND input_tokens IS NOT NULL
                        AND output_tokens IS NOT NULL
                    ELSE input_tokens IS NULL AND output_tokens IS NULL AND estimated_cost_microusd IS NULL
                END
            )
        );
        CREATE INDEX provider_invocations_window ON quantumguard.provider_invocations (reserved_at);
        REVOKE ALL ON quantumguard.provider_quota_policies, quantumguard.provider_invocations
            FROM PUBLIC, quantumguard_api;
    """)
    op.execute("""
        CREATE FUNCTION quantumguard.reserve_provider_invocation(
            p_request_id uuid, p_provider text, p_model_id text, p_input bigint,
            p_output integer, p_cost bigint
        ) RETURNS TABLE (decision text, ticket uuid)
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            scope_id uuid;
            global_limit quantumguard.provider_quota_policies%ROWTYPE;
            org_limit quantumguard.provider_quota_policies%ROWTYPE;
            reserved_time timestamptz;
            day_start timestamptz;
            month_start timestamptz;
            usage_totals record;
        BEGIN
            -- Serialize policy changes, reservations and settlements across quota scopes.
            PERFORM pg_advisory_xact_lock(18224, 20);
            SELECT s.organization_id INTO scope_id
            FROM quantumguard.sessions AS s
            JOIN quantumguard.memberships AS m USING (organization_id, user_id)
            WHERE s.token_digest = current_setting('qg.token', true)
              AND s.user_id = nullif(current_setting('qg.user', true), '')::uuid
              AND s.organization_id = nullif(current_setting('qg.organization', true), '')::uuid
              AND s.revoked_at IS NULL AND m.active AND m.role IN ('admin', 'analyst')
              AND s.expires_at > clock_timestamp() AND s.idle_until > clock_timestamp();
            IF scope_id IS NULL THEN
                RETURN QUERY SELECT 'quota_unavailable'::text, NULL::uuid;
                RETURN;
            END IF;

            SELECT * INTO global_limit FROM quantumguard.provider_quota_policies
                WHERE organization_id IS NULL FOR UPDATE;
            IF NOT FOUND THEN
                RETURN QUERY SELECT 'quota_unavailable'::text, NULL::uuid;
                RETURN;
            END IF;
            SELECT * INTO org_limit FROM quantumguard.provider_quota_policies
                WHERE organization_id = scope_id FOR UPDATE;
            IF NOT FOUND THEN
                RETURN QUERY SELECT 'quota_unavailable'::text, NULL::uuid;
                RETURN;
            END IF;
            IF EXISTS (SELECT FROM quantumguard.provider_invocations AS i
                       WHERE (i.organization_id, i.request_id) = (scope_id, p_request_id)) THEN
                RETURN QUERY SELECT 'quota_unavailable'::text, NULL::uuid;
                RETURN;
            END IF;

            reserved_time := clock_timestamp();
            day_start := date_trunc('day', reserved_time AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
            month_start := date_trunc('month', reserved_time AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
            WITH counted AS (
                SELECT organization_id, reserved_at >= day_start AS today,
                       coalesce(input_tokens::numeric + output_tokens,
                                reserved_input_tokens::numeric + reserved_output_tokens) AS tokens,
                       coalesce(estimated_cost_microusd, reserved_cost_microusd) AS cost
                FROM quantumguard.provider_invocations
                WHERE reserved_at >= month_start AND usage_kind IS DISTINCT FROM 'not_invoked'
            )
            SELECT count(*) FILTER (WHERE today) AS global_calls,
                   coalesce(sum(tokens) FILTER (WHERE today), 0) AS global_tokens,
                   coalesce(sum(cost), 0) AS global_cost,
                   count(*) FILTER (WHERE today AND organization_id = scope_id) AS org_calls,
                   coalesce(sum(tokens) FILTER (WHERE today AND organization_id = scope_id), 0) AS org_tokens,
                   coalesce(sum(cost) FILTER (WHERE organization_id = scope_id), 0) AS org_cost
            INTO usage_totals FROM counted;

            IF usage_totals.global_calls >= global_limit.daily_calls
               OR usage_totals.org_calls >= org_limit.daily_calls
               OR usage_totals.global_tokens + p_input::numeric + p_output > global_limit.daily_tokens
               OR usage_totals.org_tokens + p_input::numeric + p_output > org_limit.daily_tokens
               OR usage_totals.global_cost + p_cost > global_limit.monthly_cost_microusd
               OR usage_totals.org_cost + p_cost > org_limit.monthly_cost_microusd THEN
                RETURN QUERY SELECT 'quota_exhausted'::text, NULL::uuid;
                RETURN;
            END IF;

            INSERT INTO quantumguard.provider_invocations
                (organization_id, request_id, provider, model_id, reserved_at,
                 reserved_input_tokens, reserved_output_tokens, reserved_cost_microusd)
            VALUES (scope_id, p_request_id, p_provider, p_model_id, reserved_time,
                    p_input, p_output, p_cost)
            RETURNING reservation_id INTO ticket;
            decision := 'reserved';
            RETURN NEXT;
        END
        $$;

        CREATE FUNCTION quantumguard.settle_provider_invocation(
            p_ticket uuid, p_kind text, p_input bigint, p_output bigint, p_cost bigint
        ) RETURNS boolean
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        BEGIN
            IF p_kind IS NULL THEN
                RETURN false;
            END IF;
            PERFORM pg_advisory_xact_lock(18224, 20);
            UPDATE quantumguard.provider_invocations
            SET usage_kind = p_kind, input_tokens = p_input, output_tokens = p_output,
                estimated_cost_microusd = p_cost, settled_at = clock_timestamp()
            WHERE reservation_id = p_ticket AND settled_at IS NULL;
            IF FOUND THEN
                RETURN true;
            END IF;
            RETURN EXISTS (
                SELECT FROM quantumguard.provider_invocations
                WHERE reservation_id = p_ticket AND settled_at IS NOT NULL
                  AND (usage_kind, input_tokens, output_tokens, estimated_cost_microusd)
                      IS NOT DISTINCT FROM (p_kind, p_input, p_output, p_cost)
            );
        END
        $$;

        REVOKE ALL ON FUNCTION
            quantumguard.reserve_provider_invocation(uuid, text, text, bigint, integer, bigint),
            quantumguard.settle_provider_invocation(uuid, text, bigint, bigint, bigint)
            FROM PUBLIC, quantumguard_api;
        GRANT EXECUTE ON FUNCTION
            quantumguard.reserve_provider_invocation(uuid, text, text, bigint, integer, bigint),
            quantumguard.settle_provider_invocation(uuid, text, bigint, bigint, bigint)
            TO quantumguard_api;
    """)


def downgrade() -> None:
    op.execute("""
        DROP FUNCTION quantumguard.settle_provider_invocation(uuid, text, bigint, bigint, bigint);
        DROP FUNCTION quantumguard.reserve_provider_invocation(uuid, text, text, bigint, integer, bigint);
        DROP TABLE quantumguard.provider_invocations, quantumguard.provider_quota_policies;
    """)
