"""Exercise the bounded LangGraph review with disposable PostgreSQL and local fixtures."""

import json
from contextlib import closing
from unittest.mock import patch
from uuid import UUID, uuid4, uuid5

from fastapi import Request
from sqlalchemy import RowMapping, text

from app.access import AccessError
from app.agents.checkpoints import Checkpoint
from app.agents.compatibility import install_compatibility_matrix
from app.agents.contracts import FindingsEvidence, RunState, SearchEvidence
from app.agents.workflow import EvidencePlan, run_review, start_review, stream_review
from app.integrations.mock_provider import MockProvider
from app.integrations.provider_contract import InvocationEstimate, ProviderRequest
from app.integrations.quota import QuotaLimits, configure_quota, invoke_provider
from integration.test_agent_checkpoints import agent_request
from integration.test_agent_knowledge import (
    COMPATIBILITY_CALL,
    QUERY,
    SEARCH_CALL,
    AgentKnowledgeTestCase,
    Caller,
)
from integration.test_risk_assessments import RiskAssessmentTestCase
from integration.test_scan_jobs import ANALYST_EMAIL

QUOTA = QuotaLimits(daily_calls=20, daily_tokens=100_000, monthly_cost_microusd=0)


class AgentWorkflowTestCase(RiskAssessmentTestCase, AgentKnowledgeTestCase):
    def full_plan(self) -> EvidencePlan:
        admin, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate(admin, headers)
        client, analyst_headers = self.caller
        source = self.scan_payload(client, analyst_headers, self.publish_inventory())
        self.application_id = UUID(str(source["application_id"]))
        assessment = self.create(client, analyst_headers, source)
        grant = self.endpoint_grant(
            admin,
            headers,
            self.alpha,
            application_id=self.application_id,
        )
        tls = self.enqueue(client, analyst_headers, grant)
        self.assertTrue(self.run_job(tls, self.fixture_result))
        self.index(self.alpha.organization_id)
        self.assertTrue(
            install_compatibility_matrix(
                self.owner, self.alpha.organization_id, self.matrix
            )
        )
        return EvidencePlan.model_validate_json(
            json.dumps(
                {
                    "calls": [
                        {"name": "get_application_context"},
                        {"name": "get_crypto_inventory", "scan_id": source["scan_id"]},
                        {
                            "name": "get_risk_findings",
                            "assessment_id": assessment["id"],
                        },
                        {"name": "get_tls_scan_results", "tls_scan_id": str(tls)},
                        SEARCH_CALL,
                        COMPATIBILITY_CALL,
                    ],
                }
            )
        )

    def quota(self, *, calls: int = 20) -> None:
        configure_quota(self.owner, None, QUOTA)
        configure_quota(
            self.owner,
            self.alpha.organization_id,
            QUOTA.model_copy(update={"daily_calls": calls}),
        )

    def begin(self, plan: EvidencePlan) -> Checkpoint:
        return start_review(
            agent_request(*self.caller),
            application_id=self.application_id,
            submission_id=uuid4(),
            plan=plan,
        )

    def execute(
        self,
        run: Checkpoint,
        plan: EvidencePlan,
        *,
        caller: Caller | None = None,
        mock: MockProvider | None = None,
    ) -> Checkpoint:
        return run_review(
            agent_request(*(caller or self.caller)),
            run_id=run.state.run_id,
            plan=plan,
            mock=mock,
        )

    def ledger(self) -> list[RowMapping]:
        with self.owner.transaction() as session:
            return list(
                session.execute(
                    text("""
                SELECT organization_id, request_id, usage_kind, settled_at
                FROM quantumguard.provider_invocations ORDER BY reserved_at
            """)
                ).mappings()
            )


class AgentWorkflowTests(AgentWorkflowTestCase):
    def test_full_graph_commits_six_references_and_uses_the_b19_mock_once(self) -> None:
        plan = self.full_plan()
        self.quota()
        initial = self.begin(plan)
        mock = MockProvider()
        with patch.object(mock, "invoke", wraps=mock.invoke) as invoked:
            final = self.execute(initial, plan, mock=mock)
            self.assertEqual(self.execute(initial, plan, mock=mock), final)
        self.assertEqual(invoked.call_count, 1)
        state = final.state
        self.assertEqual(
            (state.state, state.counters.tool_calls, state.counters.iterations),
            ("draft_ready", 6, 1),
        )
        self.assertEqual(
            tuple(item.name for item in state.evidence),
            tuple(call.name for call in plan.calls),
        )
        self.assertEqual(state.read_plan_sha256, plan.fingerprint())
        (search,) = [
            item for item in state.evidence if isinstance(item, SearchEvidence)
        ]
        (findings,) = [
            item for item in state.evidence if isinstance(item, FindingsEvidence)
        ]
        (usage,) = state.usage
        self.assertEqual(usage.usage.kind, "simulated")
        self.assertIsNone(state.pending_invocation)
        assert state.draft is not None
        (recommendation,) = state.draft.recommendations
        self.assertEqual(recommendation.citation_ids, (search.citations[0].chunk_id,))
        self.assertEqual(
            recommendation.finding_ids,
            tuple(
                uuid5(findings.assessment_id, value) for value in findings.finding_ids
            ),
        )
        (ledger,) = self.ledger()
        self.assertEqual(ledger["request_id"], usage.request_id)
        self.assertEqual(ledger["organization_id"], self.alpha.organization_id)
        self.assertIsNotNone(ledger["settled_at"])
        persisted = self.persisted(final)
        self.assertEqual(RunState.model_validate_json(persisted), state)
        self.assertNotIn(QUERY, persisted)
        self.assertNotIn(self.chunk["text"], persisted)

    def test_graph_resumes_after_a_committed_read_and_rejects_plan_or_scope_changes(
        self,
    ) -> None:
        plan = self.full_plan()
        self.quota()
        initial = self.begin(plan)
        with closing(
            stream_review(
                agent_request(*self.caller),
                run_id=initial.state.run_id,
                plan=plan,
            )
        ) as stream:
            self.assertEqual(next(stream), initial)
            progress = next(stream)
        self.assertEqual(
            (progress.revision, progress.state.counters.tool_calls), (1, 1)
        )
        (context,) = progress.state.evidence
        self.assertEqual(context.name, "get_application_context")
        self.assertEqual(self.ledger(), [])

        altered = plan.model_dump(mode="json")
        altered["calls"][4]["query"] = "different server-selected input"
        competing_plan = EvidencePlan.model_validate_json(json.dumps(altered))
        with self.assertRaises(AccessError) as mismatch:
            self.execute(initial, competing_plan)
        self.assertEqual(mismatch.exception.code, "read_plan_conflict")
        foreign = self.signed_in(organization_id=self.beta.organization_id)
        with self.assertRaises(AccessError) as denied:
            self.execute(initial, plan, caller=foreign)
        self.assertEqual(denied.exception.status, 404)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                    UPDATE quantumguard.applications SET criticality = 'critical'
                    WHERE organization_id = :org AND id = :id
                """),
                {"org": self.alpha.organization_id, "id": self.application_id},
            )
        alternate = self.signed_in(ANALYST_EMAIL)
        final = self.execute(initial, plan, caller=alternate)
        self.assertEqual(final.state.state, "draft_ready")
        self.assertEqual(final.state.counters.tool_calls, 6)
        self.assertEqual(final.state.evidence[0], context)
        self.assertEqual(len(self.ledger()), 1)

    def test_provider_settlement_survives_interruption_without_replay(self) -> None:
        plan = self.full_plan()
        self.quota()
        initial = self.begin(plan)

        def interrupted_after_invocation(
            request: Request,
            provider: MockProvider,
            invocation: ProviderRequest,
            estimate: InvocationEstimate,
        ) -> None:
            invoke_provider(request, provider, invocation, estimate)
            raise RuntimeError("Synthetic interruption after provider settlement.")

        with (
            patch(
                "app.agents.workflow.invoke_provider",
                side_effect=interrupted_after_invocation,
            ),
            self.assertRaisesRegex(RuntimeError, "Synthetic interruption"),
        ):
            self.execute(initial, plan)
        (invocation,) = self.ledger()
        self.assertIsNotNone(invocation["settled_at"])
        mock = MockProvider()
        with patch.object(mock, "invoke", wraps=mock.invoke) as invoked:
            recovered = self.execute(initial, plan, mock=mock)
            self.assertEqual(self.execute(initial, plan, mock=mock), recovered)
        invoked.assert_not_called()
        self.assertEqual(
            (recovered.state.state, recovered.state.abstention_reason),
            ("abstained", "provider_interrupted"),
        )
        self.assertEqual(len(recovered.state.evidence), 6)
        self.assertIsNone(recovered.state.draft)
        self.assertIsNone(recovered.state.pending_invocation)
        self.assertEqual(recovered.state.usage[0].request_id, invocation["request_id"])
        self.assertEqual(len(self.ledger()), 1)

    def test_graph_abstains_without_provider_when_evidence_or_quota_is_missing(
        self,
    ) -> None:
        plan = self.full_plan()
        altered = plan.model_dump(mode="json")
        altered["calls"][4]["sources"] = [{"source_id": "unavailable-synthetic-source"}]
        missing = EvidencePlan.model_validate_json(json.dumps(altered))
        mock = MockProvider()
        with patch.object(mock, "invoke", wraps=mock.invoke) as invoked:
            partial = self.execute(self.begin(missing), missing, mock=mock)
            unavailable = self.execute(self.begin(plan), plan, mock=mock)
            self.quota(calls=0)
            exhausted = self.execute(self.begin(plan), plan, mock=mock)
        invoked.assert_not_called()
        self.assertEqual(
            (partial.state.abstention_reason, partial.state.counters.tool_calls),
            ("missing_evidence", 5),
        )
        self.assertEqual(len(partial.state.evidence), 4)
        self.assertEqual(partial.state.usage, ())
        self.assertEqual(unavailable.state.abstention_reason, "quota_unavailable")
        self.assertEqual(exhausted.state.abstention_reason, "quota_exhausted")
        for denied in (unavailable, exhausted):
            self.assertEqual(len(denied.state.evidence), 6)
            self.assertEqual(denied.state.usage[0].usage.kind, "not_invoked")
            self.assertIsNone(denied.state.draft)
        self.assertEqual(self.ledger(), [])
