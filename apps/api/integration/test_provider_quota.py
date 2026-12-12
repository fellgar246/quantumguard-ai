"""Verify the provider quota gate and usage ledger with disposable PostgreSQL."""

import json
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from threading import Barrier, Event
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import Body, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.access import context_value
from app.integrations.provider_contract import (
    InvocationEstimate,
    MeteredUsage,
    ProviderFailure,
    ProviderIdentity,
    ProviderOutcome,
    ProviderRefusal,
    ProviderRequest,
    ProviderUsage,
    UnmeteredUsage,
)
from app.integrations.quota import SETTLE, QuotaLimits, configure_quota, invoke_provider
from integration.test_scan_jobs import ScanPersistenceTestCase

TOOL = "/api/v1/test-provider"
FIXTURE = (
    Path(__file__).parents[1] / "tests" / "fixtures" / "provider" / "scenarios.v1.json"
)
TEST_ESTIMATE = InvocationEstimate(input_tokens=10, cost_microusd=7)
DEFAULT_LIMITS = QuotaLimits(
    daily_calls=10, daily_tokens=1000, monthly_cost_microusd=1000
)


def metered(input_tokens: int, output_tokens: int, cost: int | None) -> MeteredUsage:
    return MeteredUsage(
        kind="reported",
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=input_tokens + output_tokens,
        estimated_cost_microusd=cost,
    )


class RecordingProvider:
    """Exercise reported usage in-process, independent of cloud credentials."""

    identity = ProviderIdentity(name="bedrock", model_id="offline-quota-fixture.v1")

    def __init__(self) -> None:
        self.calls: list[UUID] = []
        self.usage: ProviderUsage = metered(8, 2, 3)
        self.before_return: Callable[[], None] | None = None

    def invoke(self, request: ProviderRequest) -> ProviderOutcome:
        self.calls.append(request.request_id)
        if self.before_return is not None:
            self.before_return()
        if isinstance(self.usage, MeteredUsage):
            return ProviderRefusal(
                request_id=request.request_id,
                provider=self.identity,
                status="refused",
                reason="policy_refusal",
                usage=self.usage,
            )
        return ProviderFailure(
            request_id=request.request_id,
            provider=self.identity,
            status="error",
            code="timeout" if self.usage.kind == "unknown" else "quota_unavailable",
            usage=self.usage,
        )


class ProviderQuotaTests(ScanPersistenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.provider = RecordingProvider()
        self.template = json.loads(FIXTURE.read_text(encoding="utf-8"))["request"]

    def client_for(self, organization: UUID) -> tuple[TestClient, dict[str, str]]:
        client, headers = self.signed_in(organization_id=organization)
        app = client.app
        assert isinstance(app, FastAPI)

        def call_provider(
            request: Request, payload: Annotated[dict[str, object], Body()]
        ) -> JSONResponse:
            invocation = ProviderRequest.model_validate_json(json.dumps(payload))
            outcome = invoke_provider(request, self.provider, invocation, TEST_ESTIMATE)
            return JSONResponse(outcome.model_dump(mode="json"))

        app.post(TOOL, include_in_schema=False)(call_provider)
        return client, headers

    def policy(self, organization: UUID | None, **changes: int) -> None:
        configure_quota(
            self.owner,
            organization,
            QuotaLimits.model_validate(DEFAULT_LIMITS.model_dump() | changes),
        )

    def payload(self) -> dict[str, object]:
        data: dict[str, object] = self.template | {
            "request_id": str(uuid4()),
            "max_output_tokens": 30,
        }
        return data

    def invoke(
        self,
        client: TestClient,
        headers: dict[str, str],
        payload: dict[str, object] | None = None,
    ) -> dict[str, Any]:
        result = client.post(TOOL, headers=headers, json=payload or self.payload())
        self.assertEqual(result.status_code, 200, result.text)
        data: dict[str, Any] = result.json()
        return data

    def rows(self) -> list[dict[str, Any]]:
        with self.owner.transaction() as session:
            return [
                dict(row)
                for row in session.execute(
                    text("""
                SELECT * FROM quantumguard.provider_invocations ORDER BY reserved_at
            """)
                ).mappings()
            ]

    def assert_blocked(self, result: dict[str, Any], code: str) -> None:
        self.assertEqual(
            (result["status"], result["code"], result["usage"]),
            ("error", code, {"kind": "not_invoked"}),
        )

    def test_missing_policy_or_unavailable_database_ledger_blocks_invocation(
        self,
    ) -> None:
        org = self.alpha.organization_id
        client, headers = self.client_for(org)
        self.policy(org)
        self.assert_blocked(self.invoke(client, headers), "quota_unavailable")
        with self.owner.transaction() as session:
            session.execute(text("DELETE FROM quantumguard.provider_quota_policies"))
        self.policy(None)
        self.assert_blocked(self.invoke(client, headers), "quota_unavailable")
        self.policy(org)
        invalid_scope = headers | {"x-qg-workspace": str(self.beta.organization_id)}
        self.assertEqual(
            client.post(TOOL, headers=invalid_scope, json=self.payload()).status_code,
            409,
        )
        with self.owner.transaction() as session:
            session.execute(
                text("""
                REVOKE EXECUTE ON FUNCTION
                quantumguard.reserve_provider_invocation(uuid, text, text, bigint, integer, bigint)
                FROM quantumguard_api
            """)
            )
        self.assert_blocked(self.invoke(client, headers), "quota_unavailable")
        self.assertEqual(self.provider.calls, [])
        self.assertEqual(self.rows(), [])

    def test_exhaustion_in_each_dimension_of_either_scope_blocks_invocation(
        self,
    ) -> None:
        org = self.alpha.organization_id
        client, headers = self.client_for(org)
        for scope in (None, org):
            for field, maximum in (
                ("daily_calls", 0),
                ("daily_tokens", 39),
                ("monthly_cost_microusd", 6),
            ):
                with self.subTest(scope=scope, field=field):
                    self.policy(None)
                    self.policy(org)
                    self.policy(scope, **{field: maximum})
                    self.assert_blocked(self.invoke(client, headers), "quota_exhausted")
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.provider.calls, [])

    def test_organization_and_global_caps_and_replay_are_independent(self) -> None:
        self.policy(None, daily_calls=2)
        self.policy(self.alpha.organization_id, daily_calls=1)
        self.policy(self.beta.organization_id, daily_calls=2)
        alpha, a_headers = self.client_for(self.alpha.organization_id)
        beta, b_headers = self.client_for(self.beta.organization_id)
        first = self.payload()
        self.assertEqual(self.invoke(alpha, a_headers, first)["status"], "refused")
        self.assert_blocked(self.invoke(alpha, a_headers, first), "quota_unavailable")
        self.assert_blocked(self.invoke(alpha, a_headers), "quota_exhausted")
        self.assertEqual(self.invoke(beta, b_headers, first)["status"], "refused")
        self.assert_blocked(self.invoke(beta, b_headers), "quota_exhausted")
        self.assertEqual(len(self.provider.calls), 2)
        self.assertEqual(
            [item["organization_id"] for item in self.rows()],
            [self.alpha.organization_id, self.beta.organization_id],
        )

    def test_concurrent_workspaces_only_invoke_once_with_the_final_global_slot(
        self,
    ) -> None:
        self.policy(None, daily_calls=1)
        self.policy(self.alpha.organization_id)
        self.policy(self.beta.organization_id)
        alpha, a_headers = self.client_for(self.alpha.organization_id)
        beta, b_headers = self.client_for(self.beta.organization_id)
        entered, release = Event(), Event()
        start = Barrier(2)

        def wait_inside_provider() -> None:
            entered.set()
            if not release.wait(timeout=10):
                raise RuntimeError("The test did not release the provider.")

        self.provider.before_return = wait_inside_provider

        def simultaneous(client: TestClient, headers: dict[str, str]) -> dict[str, Any]:
            start.wait(timeout=5)
            return self.invoke(client, headers)

        with ThreadPoolExecutor(max_workers=2) as users:
            contenders = (
                users.submit(simultaneous, alpha, a_headers),
                users.submit(simultaneous, beta, b_headers),
            )
            try:
                self.assertTrue(entered.wait(timeout=5))
                (pending,) = self.rows()
                self.assertIsNone(pending["usage_kind"])
                done, running = wait(contenders, timeout=5, return_when=FIRST_COMPLETED)
                (denied,) = done
                (admitted,) = running
                self.assert_blocked(denied.result(), "quota_exhausted")
            finally:
                release.set()
            self.assertEqual(admitted.result(timeout=5)["status"], "refused")
        self.assertEqual(len(self.provider.calls), 1)
        self.assertEqual(self.rows()[0]["usage_kind"], "reported")

    def test_deferred_postgresql_failure_at_commit_cannot_invoke(self) -> None:
        org = self.alpha.organization_id
        self.policy(None)
        self.policy(org)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                CREATE FUNCTION quantumguard.reject_fixture_reservation() RETURNS trigger
                LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'Deferred fixture reservation failure';
                END;
                $$;
                CREATE CONSTRAINT TRIGGER fixture_reservation_at_commit
                    AFTER INSERT ON quantumguard.provider_invocations
                    DEFERRABLE INITIALLY DEFERRED
                    FOR EACH ROW EXECUTE FUNCTION quantumguard.reject_fixture_reservation();
            """)
            )
        try:
            client, headers = self.client_for(org)
            self.assert_blocked(self.invoke(client, headers), "quota_unavailable")
            self.assertEqual(self.rows(), [])
            self.assertEqual(self.provider.calls, [])
        finally:
            with self.owner.transaction() as session:
                session.execute(
                    text("""
                    DROP TRIGGER fixture_reservation_at_commit ON quantumguard.provider_invocations;
                    DROP FUNCTION quantumguard.reject_fixture_reservation();
                """)
                )

    def test_reconciles_reported_partial_unknown_and_skipped_usage(self) -> None:
        org = self.alpha.organization_id
        self.policy(None, daily_tokens=90, monthly_cost_microusd=17)
        self.policy(org, daily_tokens=90, monthly_cost_microusd=17)
        client, headers = self.client_for(org)
        self.assertEqual(self.invoke(client, headers)["usage"]["total_tokens"], 10)

        self.provider.usage = metered(8, 2, None)
        self.assertIsNone(
            self.invoke(client, headers)["usage"]["estimated_cost_microusd"]
        )
        self.provider.usage = UnmeteredUsage(kind="not_invoked")
        self.assertEqual(self.invoke(client, headers)["usage"]["kind"], "not_invoked")

        def raise_timeout() -> None:
            raise TimeoutError("Private provider fixture timeout")

        self.provider.before_return = raise_timeout
        with self.assertLogs(
            "uvicorn.error.quantumguard.provider", level="INFO"
        ) as captured:
            unknown = self.invoke(client, headers)
        self.assertEqual(
            (unknown["code"], unknown["usage"]["kind"]), ("timeout", "unknown")
        )
        self.assertNotIn(
            "Private provider fixture timeout", str(unknown) + " ".join(captured.output)
        )
        self.assert_blocked(self.invoke(client, headers), "quota_exhausted")
        self.assertEqual(len(self.provider.calls), 4)
        self.assertEqual(
            [row["usage_kind"] for row in self.rows()],
            ["reported", "reported", "not_invoked", "unknown"],
        )
        first, partial, skipped, unknown_row = self.rows()
        self.assertEqual(
            (
                first["input_tokens"],
                first["output_tokens"],
                first["estimated_cost_microusd"],
            ),
            (8, 2, 3),
        )
        self.assertIsNone(partial["estimated_cost_microusd"])
        self.assertIsNone(skipped["input_tokens"])
        self.assertEqual(
            (
                unknown_row["reserved_input_tokens"],
                unknown_row["reserved_output_tokens"],
                unknown_row["reserved_cost_microusd"],
            ),
            (10, 30, 7),
        )

    def test_actual_usage_overrun_is_recorded_and_exhausts_remaining_quota(
        self,
    ) -> None:
        org = self.alpha.organization_id
        self.policy(None, daily_tokens=40)
        self.policy(org, daily_tokens=40)
        self.provider.usage = metered(60, 1, 3)
        client, headers = self.client_for(org)
        self.assertEqual(self.invoke(client, headers)["usage"]["total_tokens"], 61)
        self.assertEqual(self.rows()[0]["input_tokens"], 60)
        self.assert_blocked(self.invoke(client, headers), "quota_exhausted")
        self.assertEqual(len(self.provider.calls), 1)

    def test_failed_reconciliation_keeps_hold_and_replay_is_idempotent(self) -> None:
        org = self.alpha.organization_id
        self.policy(None, daily_calls=1)
        self.policy(org)

        def break_settlement() -> None:
            with self.owner.transaction() as session:
                session.execute(
                    text("""
                    REVOKE EXECUTE ON FUNCTION
                    quantumguard.settle_provider_invocation(uuid, text, bigint, bigint, bigint)
                    FROM quantumguard_api
                """)
                )

        self.provider.before_return = break_settlement
        client, headers = self.client_for(org)
        result = self.invoke(client, headers)
        self.assertEqual(
            (result["code"], result["usage"]["total_tokens"]), ("quota_unavailable", 10)
        )
        (pending,) = self.rows()
        self.assertIsNone(pending["settled_at"])
        self.assert_blocked(self.invoke(client, headers), "quota_exhausted")
        self.assertEqual(len(self.provider.calls), 1)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                GRANT EXECUTE ON FUNCTION
                quantumguard.settle_provider_invocation(uuid, text, bigint, bigint, bigint)
                TO quantumguard_api
            """)
            )
        counts = {
            "ticket": pending["reservation_id"],
            "usage_kind": "reported",
            "input_tokens": 8,
            "output_tokens": 2,
            "cost": 3,
        }
        with self.runtime.transaction() as session:
            self.assertTrue(session.scalar(SETTLE, counts))
            self.assertTrue(session.scalar(SETTLE, counts))
            self.assertFalse(session.scalar(SETTLE, counts | {"cost": 0}))
            self.assertFalse(session.scalar(SETTLE, counts | {"ticket": uuid4()}))
        self.assertEqual(self.rows()[0]["estimated_cost_microusd"], 3)
        # The runtime role reads the ledger and policies only for the active
        # organization (0028_audit_and_usage_reads) and can never write them.
        visible = """
            SELECT (SELECT count(*) FROM quantumguard.provider_quota_policies),
                   (SELECT count(*) FROM quantumguard.provider_quota_policies
                    WHERE organization_id IS NULL),
                   (SELECT count(*) FROM quantumguard.provider_invocations)
        """
        for scope, expected in (
            (None, (0, 0, 0)),
            (org, (1, 0, 1)),
            (self.beta.organization_id, (0, 0, 0)),
        ):
            with self.subTest(scope=scope), self.runtime.transaction() as session:
                if scope is not None:
                    context_value(session, "organization", scope)
                self.assertEqual(tuple(session.execute(text(visible)).one()), expected)
        for statement in (
            "UPDATE quantumguard.provider_quota_policies SET daily_calls = 99",
            "DELETE FROM quantumguard.provider_quota_policies",
            "UPDATE quantumguard.provider_invocations SET estimated_cost_microusd = 0",
            "DELETE FROM quantumguard.provider_invocations",
        ):
            with (
                self.subTest(statement=statement),
                self.assertRaises(DBAPIError) as denied,
                self.runtime.transaction() as session,
            ):
                context_value(session, "organization", org)
                session.execute(text(statement))
            self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "42501")
