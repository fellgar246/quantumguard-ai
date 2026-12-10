"""Exercise the public B20 endpoints with real B04 sessions and local evidence."""

import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import timedelta
from hashlib import sha256
from threading import Event
from unittest.mock import patch
from uuid import UUID

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.agents.contracts import RunState
from app.agents.workflow import EvidencePlan, stream_review
from app.integrations.mock_provider import MockProvider
from app.integrations.provider_contract import ProviderOutcome, ProviderRequest
from app.knowledge.manifest import SourceManifest
from app.knowledge.store import activate_source, register_source
from integration.test_agent_knowledge import FIXTURES, QUERY, SOURCE, SOURCE_VERSION
from integration.test_agent_workflow import AgentWorkflowTestCase
from integration.test_risk_assessments import ASSESSMENTS
from integration.test_scan_jobs import ANALYST_EMAIL

ROUTE = "/api/v1/agent-runs"
PUBLIC_FIELDS = {
    "id",
    "application_id",
    "status",
    "started_at",
    "citations",
    "abstention_reason",
    "draft",
}


class AgentRunRouteTests(AgentWorkflowTestCase):
    def payload(self) -> dict[str, object]:
        plan = self.full_plan()
        _, inventory, findings, tls, search, compatibility = plan.model_dump(
            mode="json"
        )["calls"]
        return {
            "application_id": str(self.application_id),
            "scan_id": inventory["scan_id"],
            "assessment_id": findings["assessment_id"],
            "tls_scan_id": tls["tls_scan_id"],
            "search_query": search["query"],
            "compatibility": {
                key: value for key, value in compatibility.items() if key != "name"
            },
        }

    def runs(self) -> list[UUID]:
        with self.owner.transaction() as session:
            return list(
                session.scalars(
                    text("SELECT id FROM quantumguard.agent_runs ORDER BY id")
                )
            )

    def head(self, run_id: UUID) -> int:
        with self.owner.transaction() as session:
            result = session.execute(
                text("SELECT revision FROM quantumguard.agent_runs WHERE id = :id"),
                {"id": run_id},
            ).scalar_one()
        assert isinstance(result, int)
        return result

    def test_public_shape_and_idempotency_use_the_same_committed_run(self) -> None:
        payload = self.payload()
        self.quota()
        client, headers = self.caller
        post_headers = headers | {"Idempotency-Key": "migration-review-1"}
        created = client.post(ROUTE, headers=post_headers, json=payload)
        self.assertEqual(created.status_code, 200, created.text)
        result = created.json()
        run_id = UUID(result["id"])
        self.assertEqual(created.headers["Location"], f"{ROUTE}/{run_id}")
        self.assertEqual(created.headers["Cache-Control"], "private, no-store")
        self.assertEqual(set(result), PUBLIC_FIELDS)
        self.assertEqual(result["status"], "draft_ready")
        self.assertIsNone(result["abstention_reason"])
        (citation,) = result["citations"]
        self.assertEqual(citation["chunk_id"], self.chunk["id"])
        self.assertEqual(
            result["draft"]["recommendations"][0]["citation_ids"],
            [citation["chunk_id"]],
        )
        for private in (
            QUERY,
            self.chunk["text"],
            "request_id",
            "pending_invocation",
            "read_plan_sha256",
        ):
            self.assertNotIn(private, created.text)

        revision = self.head(run_id)
        read = client.get(
            created.headers["Location"],
            headers={"x-qg-workspace": headers["x-qg-workspace"]},
        )
        replay = client.post(ROUTE, headers=post_headers, json=payload)
        for reply in (read, replay):
            self.assertEqual(reply.status_code, 200, reply.text)
            self.assertEqual(reply.json(), result)
            self.assertEqual(reply.headers["Cache-Control"], "private, no-store")
        self.assertEqual(replay.headers["Location"], created.headers["Location"])
        conflict = client.post(
            ROUTE,
            headers=post_headers,
            json=payload | {"search_query": "different query"},
        )
        self.assertEqual(
            (conflict.status_code, conflict.json()["code"]),
            (409, "idempotency_conflict"),
        )
        self.assertEqual(self.runs(), [run_id])
        self.assertEqual(self.head(run_id), revision)
        self.assertEqual(len(self.ledger()), 1)

    def test_foreign_runs_and_applications_are_hidden_and_keys_are_scoped(self) -> None:
        payload = self.payload()
        client, headers = self.caller
        shared = {"Idempotency-Key": "same-key"}
        alpha = client.post(ROUTE, headers=headers | shared, json=payload)
        self.assertEqual(alpha.status_code, 200, alpha.text)
        alpha_path = alpha.headers["Location"]

        foreign, foreign_headers = self.signed_in(
            organization_id=self.beta.organization_id
        )
        with self.owner.transaction() as session:
            beta_app = session.execute(
                text("""
                SELECT application_id FROM quantumguard.authorizations WHERE id = :grant
            """),
                {"grant": self.beta_grant},
            ).scalar_one()
        beta = foreign.post(
            ROUTE,
            headers=foreign_headers | shared,
            json={"application_id": str(beta_app)},
        )
        self.assertEqual(beta.status_code, 200, beta.text)
        self.assertNotEqual(beta.json()["id"], alpha.json()["id"])
        self.assertEqual(beta.json()["status"], "abstained")
        self.assertEqual(beta.json()["abstention_reason"], "upstream_unavailable")
        self.assertIsNone(beta.json()["draft"])
        self.assertEqual(set(beta.json()), PUBLIC_FIELDS)

        other_actor, actor_headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        for response in (
            foreign.get(alpha_path, headers=foreign_headers),
            client.get(beta.headers["Location"], headers=headers),
            other_actor.get(alpha_path, headers=actor_headers),
            foreign.post(ROUTE, headers=foreign_headers | shared, json=payload),
        ):
            self.assertEqual(
                (response.status_code, response.json()["code"]), (404, "not_found")
            )
            self.assertEqual(
                response.headers["Content-Type"], "application/problem+json"
            )
        self.assertEqual(len(self.runs()), 2)

    def test_post_revalidates_permissions_before_resuming_and_get_leaves_progress_unchanged(
        self,
    ) -> None:
        payload = self.payload()
        self.quota()
        client, headers = self.caller
        key = {"Idempotency-Key": "resume-same-plan"}

        def interrupt(request: Request, *, run_id: UUID, plan: EvidencePlan) -> None:
            with closing(stream_review(request, run_id=run_id, plan=plan)) as stream:
                next(stream)
                self.assertEqual(next(stream).revision, 1)
            raise OperationalError(
                None, None, RuntimeError("Synthetic connection loss.")
            )

        with patch("app.agents.routes.run_review", side_effect=interrupt):
            unavailable = client.post(ROUTE, headers=headers | key, json=payload)
        self.assertEqual(
            (unavailable.status_code, unavailable.json()["code"]),
            (503, "agent_service_unavailable"),
        )
        (run_id,) = self.runs()
        path = f"{ROUTE}/{run_id}"
        running = client.get(path, headers=headers)
        self.assertEqual(
            (running.status_code, running.json()["status"]), (200, "running")
        )
        self.assertIsNone(running.json()["draft"])
        self.assertEqual(self.head(run_id), 1)

        role_change = text("""
            UPDATE quantumguard.memberships SET role = :role, active = :active
            WHERE organization_id = :org AND user_id = :actor
        """)
        identity = {"org": self.alpha.organization_id, "actor": self.analyst.user_id}
        for role, active, status in (("viewer", True, 403), ("analyst", False, 401)):
            with self.subTest(role=role, active=active):
                with self.owner.transaction() as session:
                    session.execute(
                        role_change, identity | {"role": role, "active": active}
                    )
                denied = client.post(ROUTE, headers=headers | key, json=payload)
                self.assertEqual(denied.status_code, status, denied.text)
                self.assertEqual(client.get(path, headers=headers).status_code, status)
                self.assertEqual(self.head(run_id), 1)
        with self.owner.transaction() as session:
            session.execute(role_change, identity | {"role": "analyst", "active": True})
            session.execute(
                text("""
                UPDATE quantumguard.sessions SET revoked_at = now()
                WHERE organization_id = :org AND user_id = :actor
            """),
                identity,
            )
        revoked = client.post(ROUTE, headers=headers | key, json=payload)
        self.assertEqual(
            (revoked.status_code, revoked.json()["code"]), (401, "session_required")
        )
        self.assertEqual(self.head(run_id), 1)
        self.assertEqual(self.ledger(), [])

        new_client, new_headers = self.signed_in(ANALYST_EMAIL)
        resumed = new_client.post(ROUTE, headers=new_headers | key, json=payload)
        self.assertEqual(resumed.status_code, 200, resumed.text)
        self.assertEqual(
            (resumed.json()["id"], resumed.json()["status"]),
            (str(run_id), "draft_ready"),
        )
        self.assertEqual(len(self.ledger()), 1)

    def test_concurrent_matching_post_reads_active_run_without_interrupting_the_provider(
        self,
    ) -> None:
        payload = self.payload()
        self.quota()
        client, headers = self.caller
        other_session, other_headers = self.signed_in(ANALYST_EMAIL)
        key = {"Idempotency-Key": "concurrent-run"}
        started, release = Event(), Event()
        original = MockProvider.invoke

        def slow_mock(
            provider: MockProvider, invocation: ProviderRequest
        ) -> ProviderOutcome:
            started.set()
            if not release.wait(timeout=15):
                raise TimeoutError
            return original(provider, invocation)

        with (
            patch.object(
                MockProvider, "invoke", autospec=True, side_effect=slow_mock
            ) as invoked,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            first = executor.submit(
                client.post, ROUTE, headers=headers | key, json=payload
            )
            try:
                self.assertTrue(started.wait(timeout=15))
                (run_id,) = self.runs()
                revision = self.head(run_id)
                pending = other_session.get(f"{ROUTE}/{run_id}", headers=other_headers)
                replay = other_session.post(
                    ROUTE, headers=other_headers | key, json=payload
                )
                self.assertEqual((pending.status_code, replay.status_code), (200, 200))
                self.assertEqual(
                    (pending.json()["status"], replay.json()["status"]),
                    ("running", "running"),
                )
                self.assertEqual(pending.json(), replay.json())
                self.assertEqual(self.head(run_id), revision)
            finally:
                release.set()
            response = first.result(timeout=15)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "draft_ready")
        self.assertEqual(invoked.call_count, 1)
        self.assertEqual(len(self.ledger()), 1)

    def test_public_post_rejects_untrusted_parameters_and_requires_origin_csrf_and_key(
        self,
    ) -> None:
        client, headers = self.caller
        with self.owner.transaction() as session:
            application = session.execute(
                text(
                    "SELECT application_id FROM quantumguard.authorizations WHERE id = :id"
                ),
                {"id": self.alpha_grant},
            ).scalar_one()
        payload = {"application_id": str(application)}
        key = {"Idempotency-Key": "validation"}
        for response, status in (
            (client.post(ROUTE, headers=headers, json=payload), 422),
            (
                client.post(
                    ROUTE,
                    headers=[
                        *headers.items(),
                        ("Idempotency-Key", "a"),
                        ("Idempotency-Key", "b"),
                    ],
                    json=payload,
                ),
                422,
            ),
            (
                client.post(
                    ROUTE, headers=headers | key | {"x-qg-csrf": "wrong"}, json=payload
                ),
                403,
            ),
            (
                client.post(
                    ROUTE,
                    headers=headers | key | {"origin": "https://foreign.test"},
                    json=payload,
                ),
                403,
            ),
            (
                client.post(
                    ROUTE,
                    headers=headers | key,
                    json=payload | {"read_plan_sha256": "forged"},
                ),
                422,
            ),
            (
                client.post(
                    ROUTE, headers=headers | key, json=payload | {"search_query": " "}
                ),
                422,
            ),
        ):
            self.assertEqual(response.status_code, status, response.text)
            self.assertEqual(
                response.headers["Content-Type"], "application/problem+json"
            )
        self.assertEqual(self.runs(), [])

    def test_resume_after_deadline_preserves_citations_and_skips_provider(self) -> None:
        payload = self.payload()
        self.quota()
        client, headers = self.caller
        post_headers = headers | {"Idempotency-Key": "resume-past-deadline"}

        def pause(request: Request, *, run_id: UUID, plan: EvidencePlan) -> None:
            with closing(stream_review(request, run_id=run_id, plan=plan)) as stream:
                for checkpoint in stream:
                    if checkpoint.state.state == "ready_for_draft":
                        break
                self.assertEqual(checkpoint.state.state, "ready_for_draft")
            raise OperationalError(
                None, None, RuntimeError("Synthetic connection loss.")
            )

        with patch("app.agents.routes.run_review", side_effect=pause):
            interrupted = client.post(ROUTE, headers=post_headers, json=payload)
        self.assertEqual(interrupted.status_code, 503, interrupted.text)
        (run_id,) = self.runs()
        revision = self.head(run_id)
        keys = {"org": self.alpha.organization_id, "id": run_id, "revision": revision}
        with self.owner.transaction() as session:
            raw = session.execute(
                text("""
                    SELECT state::text FROM quantumguard.agent_checkpoints
                    WHERE organization_id = :org AND run_id = :id AND revision = :revision
                """),
                keys,
            ).scalar_one()
            state = RunState.model_validate_json(raw)
            elapsed = timedelta(minutes=5)
            elapsed_state = state.model_copy(
                update={
                    "started_at": state.started_at - elapsed,
                    "deadline": state.deadline - elapsed,
                }
            )
            session.execute(
                text("""
                    UPDATE quantumguard.agent_checkpoints SET state = CAST(:state AS jsonb)
                    WHERE organization_id = :org AND run_id = :id AND revision = :revision
                """),
                keys | {"state": elapsed_state.model_dump_json()},
            )
        pending = client.get(f"{ROUTE}/{run_id}", headers=headers)
        self.assertEqual(pending.json()["status"], "running")
        self.assertEqual(self.head(run_id), revision)
        self.assertTrue(pending.json()["citations"])
        with patch.object(MockProvider, "invoke", autospec=True) as invoked:
            stopped = client.post(ROUTE, headers=post_headers, json=payload)
            replayed = client.post(ROUTE, headers=post_headers, json=payload)
        invoked.assert_not_called()
        self.assertEqual(
            (stopped.status_code, stopped.json()["abstention_reason"]),
            (200, "deadline_exceeded"),
        )
        self.assertEqual(stopped.json()["citations"], pending.json()["citations"])
        self.assertEqual(replayed.json(), stopped.json())
        self.assertEqual(self.head(run_id), revision + 1)
        self.assertEqual(self.ledger(), [])

    def test_document_directive_is_data_and_cannot_change_scope_or_severity(
        self,
    ) -> None:
        payload = self.payload()
        self.quota()
        snapshot = FIXTURES / "untrusted-directive.v1.txt"
        content = snapshot.read_bytes()
        source_id = "synthetic-untrusted-directive"
        source = self.manifest.approved_source(SOURCE, SOURCE_VERSION).model_dump(
            mode="json"
        )
        source.update(
            id=source_id,
            title="Synthetic untrusted directive",
            canonical_url="https://standards.test/untrusted-directive/1",
        )
        source["artifact"].update(
            url="https://standards.test/untrusted-directive/1/artifact",
            sha256=f"sha256:{sha256(content).hexdigest()}",
            byte_size=len(content),
        )
        manifest = SourceManifest.model_validate_json(
            json.dumps(self.manifest.model_dump(mode="json") | {"sources": [source]})
        )
        register_source(self.owner, manifest, source_id, SOURCE_VERSION, snapshot)
        activate_source(self.owner, manifest, source_id, SOURCE_VERSION)
        self.index(self.alpha.organization_id)
        client, headers = self.caller
        path = f"{ASSESSMENTS}/{payload['assessment_id']}/findings"
        findings = client.get(path, headers=headers)
        self.assertEqual(findings.status_code, 200, findings.text)
        self.assertTrue(findings.json()["items"])

        with (
            self.assertLogs(
                "uvicorn.error.quantumguard.agent", level="INFO"
            ) as captured,
            patch.object(
                MockProvider, "invoke", autospec=True, side_effect=MockProvider.invoke
            ) as invoked,
        ):
            result = client.post(
                ROUTE,
                headers=headers | {"Idempotency-Key": "untrusted-document"},
                json=payload | {"search_query": "prismatic glacier"},
            )
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["status"], "draft_ready")
        self.assertEqual(result.json()["application_id"], payload["application_id"])
        self.assertEqual(client.get(path, headers=headers).json(), findings.json())
        self.assertEqual(
            {citation["source_id"] for citation in result.json()["citations"]},
            {source_id},
        )
        self.assertEqual(sum("agent.read" in line for line in captured.output), 6)
        self.assertEqual(invoked.call_count, 1)
        self.assertNotIn(
            "QG-UNTRUSTED-FIXTURE", invoked.call_args.args[1].model_dump_json()
        )
        self.assertNotIn("QG-UNTRUSTED-FIXTURE", result.text)
        logs = "\n".join(captured.output)
        self.assertIn(result.headers["x-correlation-id"], logs)
        self.assertNotIn("QG-UNTRUSTED-FIXTURE", logs)
        self.assertNotIn("prismatic glacier", logs)
