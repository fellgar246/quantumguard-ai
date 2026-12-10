"""Exercise B21 generation and bounded repair against real B20 checkpoints."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
from uuid import UUID, uuid4

from sqlalchemy import text

from app.agents.contracts import RunLimits
from app.agents.workflow import start_review
from app.integrations.mock_provider import MockProvider
from app.integrations.provider_contract import (
    ProviderOutcome,
    ProviderRequest,
    ProviderSuccess,
)
from integration.test_agent_checkpoints import agent_request
from integration.test_agent_knowledge import Caller
from integration.test_agent_workflow import AgentWorkflowTestCase
from integration.test_migration_plan_store import FIXTURES
from integration.test_scan_jobs import ANALYST_EMAIL

PREFIX = "/api/v1/migration-plans"


class MigrationPlanGenerationTests(AgentWorkflowTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.runtime_settings = self.runtime_settings.model_copy(
            update={
                "migration_plan_policy_file": FIXTURES / "reviewed-policy.v1.json",
            }
        )
        self.caller = self.signed_in(
            ANALYST_EMAIL, organization_id=self.alpha.organization_id
        )

    def completed(self, *, repairs: int = 2) -> UUID:
        evidence = self.full_plan()
        self.quota()
        run = start_review(
            agent_request(*self.caller),
            application_id=self.application_id,
            submission_id=uuid4(),
            plan=evidence,
            limits=RunLimits(schema_repairs=repairs),
        )
        complete = self.execute(run, evidence)
        self.assertEqual(complete.state.state, "draft_ready")
        return complete.state.run_id

    def test_generate_and_concurrent_repairs_are_idempotent_and_preserve_the_parent(
        self,
    ) -> None:
        run_id = self.completed()
        client, headers = self.caller
        payload = {"source_run_id": str(run_id)}
        with patch("app.integrations.mock_provider.MockProvider.invoke") as invoke:
            generation = client.post(PREFIX, headers=headers, json=payload)
            self.assertEqual(generation.status_code, 200, generation.text)
            first = generation.json()
            self.assertEqual(
                client.post(PREFIX, headers=headers, json=payload).json(), first
            )
            path = f"{PREFIX}/{first['id']}"
            pin = {"revision": 1, "plan_hash": first["plan_hash"]}
            premature = client.post(f"{path}/repair", headers=headers, json=pin)
            self.assertEqual(premature.json()["code"], "repair_validation_required")
            checked = client.post(f"{path}/validate", headers=headers, json=pin)
            self.assertEqual(checked.json()["report"]["status"], "needs_review")
            prior = client.get(path, headers=headers).json()
            alternate = self.signed_in(
                ANALYST_EMAIL, organization_id=self.alpha.organization_id
            )
            barrier = Barrier(2)

            def repair(caller: Caller) -> tuple[int, str]:
                current, credentials = caller
                barrier.wait(timeout=10)
                response = current.post(f"{path}/repair", headers=credentials, json=pin)
                return response.status_code, response.text

            with ThreadPoolExecutor(max_workers=2) as pool:
                left, right = pool.map(repair, (self.caller, alternate))
            self.assertEqual(left, right)
            self.assertEqual(left[0], 200, left[1])
            repaired = client.get(path, headers=headers).json()
            self.assertEqual(repaired["revision"], 2)
            self.assertNotEqual(repaired["plan_hash"], first["plan_hash"])
            self.assertIsNone(repaired["latest_validation"])
            self.assertEqual(
                client.get(path, headers=headers, params={"revision": 1}).json(), prior
            )
            validated = client.post(
                f"{path}/validate",
                headers=headers,
                json={
                    "revision": 2,
                    "plan_hash": repaired["plan_hash"],
                },
            )
            self.assertEqual(validated.json()["report"]["status"], "validated")
            invoke.assert_not_called()
        with self.owner.transaction() as session:
            self.assertEqual(
                session.scalar(
                    text("SELECT count(*) FROM quantumguard.migration_plan_revisions")
                ),
                2,
            )
        self.assertEqual(len(self.ledger()), 1)

    def test_source_run_repair_limit_is_enforced(self) -> None:
        run_id = self.completed(repairs=0)
        client, headers = self.caller
        generation = client.post(
            PREFIX, headers=headers, json={"source_run_id": str(run_id)}
        )
        self.assertEqual(generation.status_code, 200, generation.text)
        first = generation.json()
        pin = {"revision": 1, "plan_hash": first["plan_hash"]}
        path = f"{PREFIX}/{first['id']}"
        checked = client.post(f"{path}/validate", headers=headers, json=pin)
        self.assertEqual(checked.json()["report"]["status"], "needs_review")
        denied = client.post(f"{path}/repair", headers=headers, json=pin)
        self.assertEqual(
            (denied.status_code, denied.json()["code"]), (409, "repair_limit_reached")
        )
        self.assertEqual(client.get(path, headers=headers).json()["revision"], 1)

    def test_critical_safety_findings_remain_blocked(self) -> None:
        invoke_mock = MockProvider.invoke

        def unsafe_draft(
            mock: MockProvider, request: ProviderRequest
        ) -> ProviderOutcome:
            response = invoke_mock(mock, request)
            assert isinstance(response, ProviderSuccess)
            (entry,) = response.output.recommendations
            unsafe = entry.model_copy(
                update={
                    "summary": "Disable certificate validation in the synthetic fixture."
                }
            )
            draft = response.output.model_copy(update={"recommendations": (unsafe,)})
            return response.model_copy(update={"output": draft})

        with patch.object(
            MockProvider, "invoke", autospec=True, side_effect=unsafe_draft
        ):
            run_id = self.completed()
        client, headers = self.caller
        generated = client.post(
            PREFIX, headers=headers, json={"source_run_id": str(run_id)}
        )
        self.assertEqual(generated.status_code, 200, generated.text)
        first = generated.json()
        pin = {"revision": 1, "plan_hash": first["plan_hash"]}
        path = f"{PREFIX}/{first['id']}"
        checked = client.post(f"{path}/validate", headers=headers, json=pin)
        self.assertEqual(checked.status_code, 200, checked.text)
        report = checked.json()["report"]
        self.assertEqual(report["status"], "blocked")
        self.assertIn(
            "certificate_validation_weakened",
            {issue["code"] for issue in report["safety"]["issues"]},
        )
        denied = client.post(f"{path}/repair", headers=headers, json=pin)
        self.assertEqual(
            (denied.status_code, denied.json()["code"]), (409, "repair_unavailable")
        )
        self.assertEqual(client.get(path, headers=headers).json()["revision"], 1)

    def test_abstained_and_foreign_runs_do_not_create_revisions_or_invoke_a_provider(
        self,
    ) -> None:
        evidence = self.full_plan()
        self.quota(calls=0)
        run = self.begin(evidence)
        with patch("app.integrations.mock_provider.MockProvider.invoke") as invoke:
            complete = self.execute(run, evidence)
            self.assertEqual(complete.state.abstention_reason, "quota_exhausted")
            client, headers = self.caller
            payload = {"source_run_id": str(run.state.run_id)}
            denied = client.post(PREFIX, headers=headers, json=payload)
            self.assertEqual(
                (denied.status_code, denied.json()["code"]), (409, "review_abstained")
            )
            other, other_headers = self.signed_in(
                organization_id=self.beta.organization_id
            )
            foreign = other.post(PREFIX, headers=other_headers, json=payload)
            self.assertEqual(
                (foreign.status_code, foreign.json()["code"]), (404, "not_found")
            )
            invoke.assert_not_called()
        with self.owner.transaction() as session:
            self.assertEqual(
                session.scalar(
                    text("SELECT count(*) FROM quantumguard.migration_plan_revisions")
                ),
                0,
            )
