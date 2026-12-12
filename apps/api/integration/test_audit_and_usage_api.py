"""Exercise B27 tenant-scoped audit events and provider usage summary in PostgreSQL."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import text

from app.access import context_value, record_audit
from app.provision import create_user
from integration.test_scan_evidence import ScanEvidenceTestCase
from integration.test_scan_jobs import ADMIN_EMAIL

VIEWER_EMAIL = "audit-viewer@fixture.example"


class AuditAndUsageApiTests(ScanEvidenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        org = self.alpha.organization_id
        with self.owner.transaction() as session:
            viewer_id = create_user(session, VIEWER_EMAIL, self.password)
            session.execute(
                text("""
                    INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                    VALUES (:org, :user, 'viewer')
                """),
                {"org": org, "user": viewer_id},
            )
        self.viewer = self.signed_in(VIEWER_EMAIL, organization_id=org)
        self.beta_admin = self.signed_in(
            ADMIN_EMAIL, organization_id=self.beta.organization_id
        )

    def test_audit_events_correlation_filter_pagination_and_tenant_isolation(self) -> None:
        corr_chain = uuid4()
        other_corr = uuid4()
        t0 = datetime.now(UTC) - timedelta(minutes=2)

        with self.owner.transaction() as session:
            context_value(session, "organization", self.alpha.organization_id)
            record_audit(
                session,
                organization_id=self.alpha.organization_id,
                actor_id=self.alpha.user_id,
                correlation_id=corr_chain,
                event="scan.completed",
                outcome="success",
                occurred_at=t0,
            )
            record_audit(
                session,
                organization_id=self.alpha.organization_id,
                actor_id=self.alpha.user_id,
                correlation_id=corr_chain,
                event="artifact.signed",
                outcome="success",
                occurred_at=t0 + timedelta(seconds=10),
            )
            record_audit(
                session,
                organization_id=self.alpha.organization_id,
                actor_id=self.alpha.user_id,
                correlation_id=other_corr,
                event="access.denied",
                outcome="denied",
                occurred_at=t0 + timedelta(seconds=20),
            )
            # Foreign org event must never appear in alpha reads
            context_value(session, "organization", self.beta.organization_id)
            record_audit(
                session,
                organization_id=self.beta.organization_id,
                actor_id=self.beta.user_id,
                correlation_id=corr_chain,
                event="foreign.secret.event",
                outcome="success",
                occurred_at=t0 + timedelta(seconds=30),
            )

        client, headers = self.viewer
        chain_res = client.get(
            f"/api/v1/audit-events?correlation_id={corr_chain}",
            headers=headers,
        )
        self.assertEqual(chain_res.status_code, 200, chain_res.text)
        body = chain_res.json()
        self.assertEqual(
            [item["event_type"] for item in body["items"]],
            ["artifact.signed", "scan.completed"],
        )
        self.assertGreaterEqual(body["audit_retention_days"], 1)

        denied_res = client.get(
            "/api/v1/audit-events?outcome=denied&event_type=access.denied",
            headers=headers,
        )
        self.assertEqual(denied_res.status_code, 200, denied_res.text)
        self.assertEqual(len(denied_res.json()["items"]), 1)
        self.assertEqual(denied_res.json()["items"][0]["outcome"], "denied")

        # Pagination with limit=1
        p1 = client.get(
            f"/api/v1/audit-events?correlation_id={corr_chain}&limit=1",
            headers=headers,
        )
        self.assertEqual(p1.status_code, 200)
        self.assertIsNotNone(p1.json()["next_cursor"])
        p2 = client.get(
            f"/api/v1/audit-events?correlation_id={corr_chain}&limit=1&cursor={p1.json()['next_cursor']}",
            headers=headers,
        )
        self.assertEqual(p2.status_code, 200)
        self.assertEqual(p2.json()["items"][0]["event_type"], "scan.completed")
        self.assertIsNone(p2.json()["next_cursor"])

        # Foreign tenant (beta) only sees its own event for corr_chain
        beta, b_headers = self.beta_admin
        beta_res = beta.get(
            f"/api/v1/audit-events?correlation_id={corr_chain}",
            headers=b_headers,
        )
        self.assertEqual(beta_res.status_code, 200)
        self.assertEqual(
            [item["event_type"] for item in beta_res.json()["items"]],
            ["foreign.secret.event"],
        )

    def test_usage_summary_separates_simulated_reported_and_unknown_and_isolates_tenants(
        self,
    ) -> None:
        now = datetime.now(UTC)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                    INSERT INTO quantumguard.provider_quota_policies
                        (organization_id, daily_calls, daily_tokens, monthly_cost_microusd)
                    VALUES (:org, 100, 200000, 15000000)
                """),
                {"org": self.alpha.organization_id},
            )
            # 1. Simulated mock invocation (cost = 0)
            session.execute(
                text("""
                    INSERT INTO quantumguard.provider_invocations (
                        organization_id, request_id, provider, model_id, reserved_at,
                        reserved_input_tokens, reserved_output_tokens, reserved_cost_microusd,
                        settled_at, usage_kind, input_tokens, output_tokens, estimated_cost_microusd
                    ) VALUES (
                        :org, :req, 'mock', 'quantumguard.migration-review.v1', :ts,
                        1000, 500, 0, :ts, 'simulated', 900, 250, 0
                    )
                """),
                {"org": self.alpha.organization_id, "req": uuid4(), "ts": now},
            )
            # 2. Reported bedrock invocation (estimated cost > 0)
            session.execute(
                text("""
                    INSERT INTO quantumguard.provider_invocations (
                        organization_id, request_id, provider, model_id, reserved_at,
                        reserved_input_tokens, reserved_output_tokens, reserved_cost_microusd,
                        settled_at, usage_kind, input_tokens, output_tokens, estimated_cost_microusd
                    ) VALUES (
                        :org, :req, 'bedrock', 'fixture.model:0', :ts,
                        2000, 1000, 50000, :ts, 'reported', 1800, 600, 32000
                    )
                """),
                {"org": self.alpha.organization_id, "req": uuid4(), "ts": now},
            )
            # 3. Unknown bedrock usage (null tokens/estimated cost)
            session.execute(
                text("""
                    INSERT INTO quantumguard.provider_invocations (
                        organization_id, request_id, provider, model_id, reserved_at,
                        reserved_input_tokens, reserved_output_tokens, reserved_cost_microusd,
                        settled_at, usage_kind, input_tokens, output_tokens, estimated_cost_microusd
                    ) VALUES (
                        :org, :req, 'bedrock', 'fixture.model:0', :ts,
                        2000, 1000, 50000, :ts, 'unknown', NULL, NULL, NULL
                    )
                """),
                {"org": self.alpha.organization_id, "req": uuid4(), "ts": now},
            )

        client, headers = self.viewer
        res = client.get("/api/v1/usage-summary", headers=headers)
        self.assertEqual(res.status_code, 200, res.text)
        summary = res.json()
        self.assertEqual(summary["policy"]["status"], "configured")
        self.assertEqual(summary["policy"]["monthly_cost_microusd"], 15000000)
        self.assertGreaterEqual(summary["retention"]["audit_retention_days"], 1)

        by_key = {(b["provider"], b["usage_kind"]): b for b in summary["buckets"]}
        self.assertEqual(by_key[("mock", "simulated")]["estimated_cost_microusd"], 0)
        self.assertEqual(by_key[("bedrock", "reported")]["estimated_cost_microusd"], 32000)
        self.assertIsNone(by_key[("bedrock", "unknown")]["estimated_cost_microusd"])
        self.assertEqual(by_key[("bedrock", "unknown")]["reserved_cost_microusd"], 50000)

        # Beta organization sees unavailable policy and zero buckets
        beta, b_headers = self.beta_admin
        beta_res = beta.get("/api/v1/usage-summary", headers=b_headers)
        self.assertEqual(beta_res.status_code, 200)
        self.assertEqual(beta_res.json()["policy"]["status"], "unavailable")
        self.assertEqual(beta_res.json()["buckets"], [])
