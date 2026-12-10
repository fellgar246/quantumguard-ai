"""Exercise durable graph checkpoints with live session checks and disposable PostgreSQL."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from uuid import UUID, uuid4

from fastapi import Request
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.access import AccessError, context_value
from app.agents.boundary import (
    AdmittedRead,
    VerifiedReadAccess,
    admit_tool,
    begin_iteration,
    complete_tool,
    finish_collection,
)
from app.agents.checkpoints import (
    Checkpoint,
    RunPlan,
    resume_run,
    save_checkpoint,
    start_run,
)
from app.integrations.mock_provider import MOCK_IDENTITY
from integration.test_scan_jobs import (
    ANALYST_EMAIL,
    ScanPersistenceTestCase,
)


def agent_request(client: TestClient, headers: dict[str, str]) -> Request:
    cookie = client.cookies["qg_session_local"]
    return Request(
        {
            "type": "http",
            "method": "POST",
            "app": client.app,
            "headers": [
                (key.encode(), value.encode()) for key, value in headers.items()
            ]
            + [(b"cookie", f"qg_session_local={cookie}".encode())],
        }
    )


class AgentCheckpointTests(ScanPersistenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.client, self.headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        self.plan = RunPlan(
            application_id=self.application(self.alpha_grant),
            provider=MOCK_IDENTITY,
            required_tools=("get_application_context",),
        )

    def application(self, grant: UUID) -> UUID:
        with self.owner.transaction() as session:
            application = session.execute(
                text(
                    "SELECT application_id FROM quantumguard.authorizations WHERE id = :grant"
                ),
                {"grant": grant},
            ).scalar_one()
            assert isinstance(application, UUID)
            return application

    def request(
        self, client: TestClient | None = None, headers: dict[str, str] | None = None
    ) -> Request:
        return agent_request(client or self.client, headers or self.headers)

    def revisions(self, run_id: UUID) -> list[int]:
        with self.owner.transaction() as session:
            return list(
                session.scalars(
                    text(
                        "SELECT revision FROM quantumguard.agent_checkpoints WHERE run_id = :run ORDER BY revision"
                    ),
                    {"run": run_id},
                )
            )

    def test_concurrent_start_retries_are_idempotent_and_bind_the_plan(self) -> None:
        alternate, headers = self.signed_in(organization_id=self.alpha.organization_id)
        requests = (self.request(), self.request(alternate, headers))
        submission_id = uuid4()
        ready = Barrier(2)

        def submit(request: Request) -> Checkpoint:
            ready.wait(timeout=10)
            return start_run(request, submission_id=submission_id, plan=self.plan)

        with ThreadPoolExecutor(max_workers=2) as executor:
            replies = list(executor.map(submit, requests))
        self.assertEqual(replies[0], replies[1])
        run_id = replies[0].state.run_id
        self.assertEqual(self.revisions(run_id), [0])
        changed = self.plan.model_copy(
            update={"application_id": self.application(self.other_grant)}
        )
        with self.assertRaises(AccessError) as caught:
            start_run(self.request(), submission_id=submission_id, plan=changed)
        self.assertEqual(caught.exception.code, "idempotency_conflict")

    def test_concurrent_checkpoint_replays_and_stale_updates_are_safe(self) -> None:
        first = start_run(self.request(), submission_id=uuid4(), plan=self.plan)
        candidate = begin_iteration(first.state, now=first.state.started_at)
        alternate, headers = self.signed_in(organization_id=self.alpha.organization_id)
        requests = (self.request(), self.request(alternate, headers))
        ready = Barrier(2)

        def save(request: Request) -> bool:
            ready.wait(timeout=10)
            return save_checkpoint(
                request, expected_revision=0, candidate=candidate
            ).applied

        with ThreadPoolExecutor(max_workers=2) as executor:
            applied = list(executor.map(save, requests))
        self.assertEqual(sorted(applied), [False, True])
        second = begin_iteration(candidate, now=candidate.started_at)
        advanced = save_checkpoint(
            self.request(), expected_revision=1, candidate=second
        )
        self.assertTrue(advanced.applied)
        older_retry = save_checkpoint(
            self.request(), expected_revision=0, candidate=candidate
        )
        self.assertEqual(older_retry.checkpoint, advanced.checkpoint)
        self.assertFalse(older_retry.applied)
        other_branch = begin_iteration(
            first.state, now=first.state.started_at, schema_repair=True
        )
        with self.assertRaises(AccessError) as caught:
            save_checkpoint(self.request(), expected_revision=0, candidate=other_branch)
        self.assertEqual(caught.exception.code, "checkpoint_conflict")
        with self.assertRaises(AccessError) as rewind:
            save_checkpoint(self.request(), expected_revision=2, candidate=first.state)
        self.assertEqual(rewind.exception.code, "invalid_checkpoint_transition")
        self.assertEqual(self.revisions(first.state.run_id), [0, 1, 2])

    def test_resume_after_commit_preserves_evidence_and_advances_without_any_tool_replay(
        self,
    ) -> None:
        request = self.request()
        run = start_run(request, submission_id=uuid4(), plan=self.plan)
        state = run.state
        access = VerifiedReadAccess(request.state.principal, state.scope)
        raw_call = b'{"name":"get_application_context"}'
        admitted = admit_tool(state, raw_call, access, now=state.started_at)
        assert isinstance(admitted, AdmittedRead)
        reservation = save_checkpoint(
            self.request(), expected_revision=0, candidate=admitted.state
        )
        self.assertTrue(reservation.applied)
        result = json.dumps(
            {
                "status": "available",
                "scope": state.scope.model_dump(mode="json"),
                "evidence": {"name": "get_application_context", "criticality": "high"},
            }
        ).encode()
        completed = complete_tool(
            admitted.state, admitted, result, access, now=state.started_at
        )
        saved = save_checkpoint(
            self.request(), expected_revision=1, candidate=completed
        )
        # A fresh login provides a new session for the same initiating actor.
        alternate, headers = self.signed_in(organization_id=self.alpha.organization_id)
        resumed = resume_run(self.request(alternate, headers), run_id=state.run_id)
        self.assertEqual(resumed, saved.checkpoint)
        draft = finish_collection(resumed.state, now=state.started_at)
        final = save_checkpoint(self.request(), expected_revision=2, candidate=draft)
        self.assertEqual(final.checkpoint.state.state, "ready_for_draft")
        self.assertEqual(resumed.state.counters.tool_calls, 1)
        self.assertEqual(
            resume_run(self.request(), run_id=state.run_id), final.checkpoint
        )
        self.assertEqual(self.revisions(state.run_id), [0, 1, 2, 3])

    def test_interrupted_read_is_closed_once_and_late_completion_conflicts(
        self,
    ) -> None:
        request = self.request()
        run = start_run(request, submission_id=uuid4(), plan=self.plan)
        state = run.state
        access = VerifiedReadAccess(request.state.principal, state.scope)
        raw_call = b'{"name":"search_security_documents","query":"private local fixture query"}'
        admitted = admit_tool(state, raw_call, access, now=state.started_at)
        assert isinstance(admitted, AdmittedRead)
        pending = save_checkpoint(
            self.request(), expected_revision=0, candidate=admitted.state
        )
        result = json.dumps(
            {
                "status": "unavailable",
                "scope": state.scope.model_dump(mode="json"),
                "reason": "upstream_unavailable",
            }
        ).encode()
        late = complete_tool(
            admitted.state, admitted, result, access, now=state.started_at
        )
        resumed = resume_run(self.request(), run_id=state.run_id)
        self.assertEqual(
            (resumed.revision, resumed.state.abstention_reason), (2, "interrupted_read")
        )
        self.assertIsNone(resumed.state.pending)
        self.assertEqual(resumed.state.counters.tool_calls, 1)
        self.assertEqual(resume_run(self.request(), run_id=state.run_id), resumed)
        replay = save_checkpoint(
            self.request(), expected_revision=0, candidate=admitted.state
        )
        self.assertEqual(replay.checkpoint, resumed)
        self.assertFalse(replay.applied)
        with self.assertRaises(AccessError) as caught:
            save_checkpoint(
                self.request(),
                expected_revision=pending.checkpoint.revision,
                candidate=late,
            )
        self.assertEqual(caught.exception.code, "checkpoint_conflict")
        with self.owner.transaction() as session:
            states = list(
                session.scalars(
                    text(
                        "SELECT state::text FROM quantumguard.agent_checkpoints WHERE run_id = :run"
                    ),
                    {"run": state.run_id},
                )
            )
        for body in states:
            self.assertNotIn("private local fixture query", body)
            self.assertNotIn(request.state.principal.token_digest, body)
        self.assertEqual(self.revisions(state.run_id), [0, 1, 2])

    def test_application_tenant_and_actor_isolation_in_service_and_rls(self) -> None:
        key = uuid4()
        alpha = start_run(self.request(), submission_id=key, plan=self.plan)
        beta_client, beta_headers = self.signed_in(
            organization_id=self.beta.organization_id
        )
        analyst_client, analyst_headers = self.signed_in(ANALYST_EMAIL)
        beta_plan = self.plan.model_copy(
            update={"application_id": self.application(self.beta_grant)}
        )
        beta = start_run(
            self.request(beta_client, beta_headers), submission_id=key, plan=beta_plan
        )
        self.assertNotEqual(alpha.state.run_id, beta.state.run_id)
        for caller in (
            self.request(beta_client, beta_headers),
            self.request(analyst_client, analyst_headers),
        ):
            with self.assertRaises(AccessError) as missing:
                resume_run(caller, run_id=alpha.state.run_id)
            self.assertEqual(missing.exception.status, 404)
            with self.assertRaises(AccessError) as denied:
                save_checkpoint(caller, expected_revision=0, candidate=alpha.state)
            self.assertEqual(denied.exception.status, 404)
        with self.assertRaises(AccessError) as missing_app:
            start_run(self.request(), submission_id=uuid4(), plan=beta_plan)
        self.assertEqual(missing_app.exception.status, 404)

        with self.runtime.transaction() as session:
            for organization, user, expected in (
                (self.beta.organization_id, self.alpha.user_id, [beta.state.run_id]),
                (self.alpha.organization_id, self.analyst.user_id, []),
                (self.alpha.organization_id, self.alpha.user_id, [alpha.state.run_id]),
            ):
                context_value(session, "organization", organization)
                context_value(session, "user", user)
                self.assertEqual(
                    list(
                        session.scalars(text("SELECT id FROM quantumguard.agent_runs"))
                    ),
                    expected,
                )
                self.assertEqual(
                    list(
                        session.scalars(
                            text("SELECT run_id FROM quantumguard.agent_checkpoints")
                        )
                    ),
                    expected,
                )
        with (
            self.assertRaises(DBAPIError) as rejected,
            self.runtime.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            context_value(session, "user", self.alpha.user_id)
            session.execute(
                text("""
                    INSERT INTO quantumguard.agent_checkpoints
                        (organization_id, run_id, revision, state)
                    VALUES (:org, :run, 1, CAST(:state AS jsonb))
                """),
                {
                    "org": self.beta.organization_id,
                    "run": beta.state.run_id,
                    "state": beta.state.model_dump_json(),
                },
            )
        self.assertIn("row-level security policy", str(rejected.exception.orig))
        self.assertEqual(self.revisions(beta.state.run_id), [0])
        with self.assertRaises(DBAPIError), self.runtime.transaction() as session:
            context_value(session, "organization", self.alpha.organization_id)
            context_value(session, "user", self.alpha.user_id)
            session.execute(
                text("UPDATE quantumguard.agent_checkpoints SET state = state")
            )

    def test_resume_rechecks_role_membership_and_revoked_session(self) -> None:
        client, headers = self.signed_in(ANALYST_EMAIL)
        request = self.request(client, headers)
        run = start_run(request, submission_id=uuid4(), plan=self.plan)
        principal = request.state.principal
        run_id = run.state.run_id
        change = text("""
            UPDATE quantumguard.memberships SET role = :role, active = :active
            WHERE organization_id = :org AND user_id = :actor
        """)
        identity = {"org": principal.organization_id, "actor": principal.user_id}
        for role, active, status in (("viewer", True, 403), ("analyst", False, 401)):
            with self.subTest(role=role, active=active):
                with self.owner.transaction() as session:
                    session.execute(change, identity | {"role": role, "active": active})
                with self.assertRaises(AccessError) as denied:
                    resume_run(request, run_id=run_id)
                self.assertEqual(denied.exception.status, status)
                self.assertEqual(self.revisions(run_id), [0])
        with self.owner.transaction() as session:
            session.execute(change, identity | {"role": "analyst", "active": True})
        self.assertEqual(resume_run(request, run_id=run_id), run)
        with self.owner.transaction() as session:
            session.execute(
                text(
                    "UPDATE quantumguard.sessions SET revoked_at = now() WHERE token_digest = :token"
                ),
                {"token": principal.token_digest},
            )
        with self.assertRaises(AccessError) as revoked:
            resume_run(request, run_id=run_id)
        self.assertEqual(revoked.exception.status, 401)
        self.assertEqual(self.revisions(run_id), [0])

    def test_expired_and_incompatible_checkpoints_fail_closed(self) -> None:
        run = start_run(self.request(), submission_id=uuid4(), plan=self.plan)
        older = run.state.model_copy(
            update={
                "started_at": run.state.started_at - timedelta(minutes=5),
                "deadline": run.state.deadline - timedelta(minutes=5),
            }
        )
        with self.owner.transaction() as session:
            session.execute(
                text(
                    "UPDATE quantumguard.agent_checkpoints SET state = CAST(:state AS jsonb) WHERE run_id = :run"
                ),
                {"run": run.state.run_id, "state": older.model_dump_json()},
            )
        expired = resume_run(self.request(), run_id=run.state.run_id)
        self.assertEqual(
            (expired.revision, expired.state.abstention_reason),
            (1, "deadline_exceeded"),
        )
        self.assertEqual(resume_run(self.request(), run_id=run.state.run_id), expired)

        with self.owner.transaction() as session:
            session.execute(
                text("""
                    UPDATE quantumguard.agent_checkpoints
                    SET state = jsonb_set(state, '{graph_version}', '"2.0.0"')
                    WHERE run_id = :run AND revision = 1
                """),
                {"run": run.state.run_id},
            )
        with self.assertRaises(AccessError) as incompatible:
            resume_run(self.request(), run_id=run.state.run_id)
        self.assertEqual(incompatible.exception.code, "checkpoint_incompatible")
        self.assertEqual(self.revisions(run.state.run_id), [0, 1])
