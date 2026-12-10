"""Verify scoped graph reads using evidence published by local fixtures."""

import json
from uuid import UUID, uuid4

from sqlalchemy import text

from app.access import AccessError
from app.agents.checkpoints import (
    Checkpoint,
    RunPlan,
    execute_evidence_read,
    resume_run,
    start_run,
)
from app.agents.contracts import RunState
from app.integrations.mock_provider import MOCK_IDENTITY
from app.scanner_contract import AssetType
from app.tls_worker import run_fixture_job
from integration.test_agent_checkpoints import agent_request
from integration.test_risk_assessments import ASSESSMENTS, RiskAssessmentTestCase
from integration.test_scan_evidence import (
    ALGORITHM_ASSET,
    algorithm_observation,
)
from integration.test_scan_inventory import LIBRARY_ASSET, SECOND_ALGORITHM_ASSET
from integration.test_scan_jobs import ANALYST_EMAIL, SNAPSHOT

CONTEXT = b'{"name":"get_application_context"}'


def inventory_call(
    scan_id: UUID, *, asset_type: AssetType | None = None, limit: int = 10
) -> bytes:
    return json.dumps(
        {
            "name": "get_crypto_inventory",
            "scan_id": str(scan_id),
            "asset_type": asset_type,
            "limit": limit,
        }
    ).encode()


def findings_call(assessment_id: UUID, *, limit: int = 10) -> bytes:
    return json.dumps(
        {
            "name": "get_risk_findings",
            "assessment_id": str(assessment_id),
            "limit": limit,
        }
    ).encode()


def tls_call(job_id: UUID) -> bytes:
    return json.dumps(
        {"name": "get_tls_scan_results", "tls_scan_id": str(job_id)}
    ).encode()


class AgentReadTests(RiskAssessmentTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.client, self.headers = self.signed_in(ANALYST_EMAIL)
        with self.owner.transaction() as session:
            application_id = session.execute(
                text(
                    "SELECT application_id FROM quantumguard.authorizations WHERE id = :grant"
                ),
                {"grant": self.alpha_grant},
            ).scalar_one()
        self.plan = RunPlan(
            application_id=application_id,
            provider=MOCK_IDENTITY,
            required_tools=("get_application_context", "get_crypto_inventory"),
        )

    def start(self, plan: RunPlan | None = None) -> Checkpoint:
        return start_run(
            agent_request(self.client, self.headers),
            submission_id=uuid4(),
            plan=plan or self.plan,
        )

    def read_checkpoint(self, checkpoint: Checkpoint, raw_call: bytes) -> Checkpoint:
        return execute_evidence_read(
            agent_request(self.client, self.headers),
            run_id=checkpoint.state.run_id,
            expected_revision=checkpoint.revision,
            raw_call=raw_call,
        )

    def persisted(self, checkpoint: Checkpoint) -> RunState:
        with self.owner.transaction() as session:
            state_json = session.execute(
                text("""
                    SELECT CAST(state AS text) FROM quantumguard.agent_checkpoints
                    WHERE organization_id = :org AND run_id = :run AND revision = :revision
                """),
                {
                    "org": self.alpha.organization_id,
                    "run": checkpoint.state.run_id,
                    "revision": checkpoint.revision,
                },
            ).scalar_one()
        return RunState.model_validate_json(state_json)

    def test_context_and_filtered_partial_inventory_store_only_bounded_references(
        self,
    ) -> None:
        scan = self.publish(
            self.alpha,
            self.alpha_grant,
            [
                algorithm_observation(1),
                algorithm_observation(2),
                {**algorithm_observation(3), "asset_id": SECOND_ALGORITHM_ASSET},
                {
                    **algorithm_observation(4),
                    "asset_id": LIBRARY_ASSET,
                    "asset_type": "library",
                    "algorithm_id": None,
                    "library_id": "npm:@noble/hashes",
                    "operation": "unknown",
                    "purpose": "unknown",
                    "language": "npm_manifest",
                    "detection_method": "manifest",
                    "usage_level": "declared_dependency",
                },
            ],
            status="partial",
        )
        scan_id = UUID(scan.rsplit("/", 1)[-1])
        scoped = self.read_checkpoint(self.start(), CONTEXT)
        raw = inventory_call(scan_id, asset_type="algorithm", limit=1)
        result = self.read_checkpoint(scoped, raw)
        self.assertEqual((scoped.revision, result.revision), (1, 2))
        self.assertEqual(
            (result.state.state, result.state.counters.tool_calls), ("collecting", 2)
        )
        self.assertIsNone(result.state.pending)
        persisted = self.persisted(result)
        self.assertEqual(persisted, result.state)
        self.assertTrue(persisted.has_required_evidence())
        self.assertEqual(
            persisted.model_dump(mode="json")["evidence"],
            [
                {"name": "get_application_context", "criticality": "high"},
                {
                    "name": "get_crypto_inventory",
                    "scan_id": str(scan_id),
                    "snapshot": SNAPSHOT,
                    "coverage": "partial",
                    "asset_type": "algorithm",
                    "asset_ids": [ALGORITHM_ASSET],
                    "has_more": True,
                },
            ],
        )
        resumed = resume_run(
            agent_request(self.client, self.headers), run_id=result.state.run_id
        )
        self.assertEqual(resumed, result)
        with self.assertRaises(AccessError) as conflict:
            self.read_checkpoint(scoped, raw)
        self.assertEqual(conflict.exception.code, "checkpoint_conflict")
        self.assertEqual(
            resume_run(
                agent_request(self.client, self.headers), run_id=result.state.run_id
            ),
            result,
        )

    def test_foreign_runs_and_scans_deny_without_exposing_references(self) -> None:
        beta_client, beta_headers = self.signed_in(
            organization_id=self.beta.organization_id
        )
        own_run = self.start()
        for grant, principal in (
            (self.beta_grant, self.beta),
            (self.other_grant, self.alpha),
        ):
            with self.subTest(grant=grant):
                scan = self.publish(principal, grant, [algorithm_observation(1)])
                checkpoint = self.read_checkpoint(
                    self.start(), inventory_call(UUID(scan.rsplit("/", 1)[-1]))
                )
                self.assertEqual(
                    self.persisted(checkpoint).abstention_reason, "access_denied"
                )
                self.assertEqual(checkpoint.state.evidence, ())
                self.assertEqual(checkpoint.state.counters.tool_calls, 0)
        for raw in (CONTEXT, inventory_call(uuid4())):
            with self.assertRaises(AccessError) as denied:
                execute_evidence_read(
                    agent_request(beta_client, beta_headers),
                    run_id=own_run.state.run_id,
                    expected_revision=own_run.revision,
                    raw_call=raw,
                )
            self.assertEqual(
                (denied.exception.status, denied.exception.code), (404, "not_found")
            )
        self.assertEqual(
            resume_run(
                agent_request(self.client, self.headers), run_id=own_run.state.run_id
            ),
            own_run,
        )

    def test_expired_inventory_abstains_before_and_after_purge(self) -> None:
        scan = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(1)])
        scan_id = UUID(scan.rsplit("/", 1)[-1])
        keys = {"org": self.alpha.organization_id, "scan": scan_id}
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_runs SET evidence_expires_at = now() - interval '1 second'
                WHERE organization_id = :org AND scan_id = :scan
            """),
                keys,
            )
        for purged in (False, True):
            with self.subTest(purged=purged):
                if purged:
                    with self.owner.transaction() as session:
                        session.execute(
                            text("""
                            DELETE FROM quantumguard.scan_reports WHERE organization_id = :org AND scan_id = :scan
                        """),
                            keys,
                        )
                context = self.read_checkpoint(self.start(), CONTEXT)
                outcome = self.read_checkpoint(context, inventory_call(scan_id))
                persisted = self.persisted(outcome)
                self.assertEqual(
                    (persisted.state, persisted.abstention_reason),
                    ("abstained", "evidence_expired"),
                )
                self.assertEqual(persisted.evidence, context.state.evidence)
                self.assertEqual(persisted.counters.tool_calls, 2)
                self.assertEqual(self.read_checkpoint(outcome, CONTEXT), outcome)

    def test_empty_filtered_and_unpublished_inventory_abstain(self) -> None:
        empty = self.publish(self.alpha, self.alpha_grant, [])
        observed = self.publish(
            self.alpha, self.alpha_grant, [algorithm_observation(1)]
        )
        queued = self.submit(self.alpha, self.alpha_grant, str(uuid4())).scan_id
        cases: tuple[tuple[UUID, AssetType | None], ...] = (
            (UUID(empty.rsplit("/", 1)[-1]), None),
            (UUID(observed.rsplit("/", 1)[-1]), "library"),
            (queued, None),
        )
        for scan_id, asset_type in cases:
            with self.subTest(scan=scan_id):
                outcome = self.read_checkpoint(
                    self.start(), inventory_call(scan_id, asset_type=asset_type)
                )
                persisted = self.persisted(outcome)
                self.assertEqual(
                    (persisted.state, persisted.abstention_reason),
                    ("abstained", "missing_evidence"),
                )
                self.assertEqual(persisted.evidence, ())
                self.assertEqual(persisted.counters.tool_calls, 1)

    def test_tool_cannot_override_scope(self) -> None:
        outcome = self.read_checkpoint(
            self.start(),
            b'{"name":"search_security_documents","query":"synthetic migration gap","organization_id":"other"}',
        )
        self.assertEqual(self.persisted(outcome).abstention_reason, "tool_denied")
        self.assertEqual(outcome.state.counters.tool_calls, 0)

    def test_finding_and_tls_references_are_bounded_and_survive_resume(self) -> None:
        admin, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate(admin, headers)
        payload = self.scan_payload(self.client, self.headers, self.publish_inventory())
        assessment = self.create(self.client, self.headers, payload)
        assessment_id = UUID(assessment["id"])
        page = self.client.get(
            f"{ASSESSMENTS}/{assessment_id}/findings", headers=self.headers
        )
        self.assertEqual(page.status_code, 200, page.text)
        findings = page.json()["items"]
        self.assertGreater(len(findings), 1)
        grant = self.endpoint_grant(
            admin,
            headers,
            self.alpha,
            application_id=self.plan.application_id,
        )
        job = self.enqueue(self.client, self.headers, grant)
        self.assertTrue(self.run_job(job, self.fixture_result))
        attempt = self.read(self.client, self.headers, job)["attempt"]
        assert isinstance(attempt, dict)
        self.assertEqual(attempt["status"], "completed")

        plan = RunPlan(
            application_id=self.plan.application_id,
            provider=MOCK_IDENTITY,
            required_tools=("get_risk_findings", "get_tls_scan_results"),
        )
        assessed = self.read_checkpoint(
            self.start(plan), findings_call(assessment_id, limit=1)
        )
        recorded = self.read_checkpoint(assessed, tls_call(job))
        state = self.persisted(recorded)
        self.assertTrue(state.has_required_evidence())
        self.assertEqual(
            (recorded.revision, state.counters.tool_calls, state.pending), (2, 2, None)
        )
        self.assertEqual(
            state.model_dump(mode="json")["evidence"],
            [
                {
                    "name": "get_risk_findings",
                    "assessment_id": str(assessment_id),
                    "finding_ids": [findings[0]["id"]],
                    "has_more": True,
                },
                {
                    "name": "get_tls_scan_results",
                    "tls_scan_id": str(job),
                    "attempt_id": attempt["id"],
                },
            ],
        )
        self.assertEqual(
            resume_run(agent_request(self.client, self.headers), run_id=state.run_id),
            recorded,
        )

    def test_risk_and_tls_reads_deny_other_organizations_and_applications(self) -> None:
        alpha, alpha_headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        self.activate(alpha, alpha_headers)
        self.activate(beta, beta_headers)
        for client, headers, principal, grant_id in (
            (alpha, alpha_headers, self.alpha, self.other_grant),
            (beta, beta_headers, self.beta, self.beta_grant),
        ):
            payload = self.scan_payload(
                client,
                headers,
                self.publish(
                    principal,
                    grant_id,
                    [algorithm_observation(1) | {"algorithm_id": "md5"}],
                ),
            )
            assessment = self.create(client, headers, payload)
            tls_scope = self.endpoint_grant(
                client,
                headers,
                principal,
                application_id=UUID(str(payload["application_id"])),
            )
            job = self.enqueue(client, headers, tls_scope)
            self.assertTrue(
                run_fixture_job(
                    self.worker, principal.organization_id, job, self.fixture_result
                )
            )
            for raw in (findings_call(UUID(assessment["id"])), tls_call(job)):
                with self.subTest(grant=grant_id, call=raw):
                    denied = self.persisted(self.read_checkpoint(self.start(), raw))
                    self.assertEqual(
                        (denied.state, denied.abstention_reason),
                        ("abstained", "access_denied"),
                    )
                    self.assertEqual(
                        (denied.counters.tool_calls, denied.evidence), (0, ())
                    )

        owned_run = self.start()
        for raw in (findings_call(uuid4()), tls_call(uuid4())):
            with self.assertRaises(AccessError) as hidden:
                execute_evidence_read(
                    agent_request(beta, beta_headers),
                    run_id=owned_run.state.run_id,
                    expected_revision=owned_run.revision,
                    raw_call=raw,
                )
            self.assertEqual(
                (hidden.exception.status, hidden.exception.code), (404, "not_found")
            )
        self.assertEqual(
            resume_run(
                agent_request(self.client, self.headers), run_id=owned_run.state.run_id
            ),
            owned_run,
        )

    def test_empty_assessment_is_distinct_from_missing_finding_rows(self) -> None:
        admin, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate(admin, headers)
        empty_scan = self.publish(self.alpha, self.alpha_grant, [])
        empty = self.create(
            self.client,
            self.headers,
            self.scan_payload(self.client, self.headers, empty_scan),
        )
        self.assertEqual(empty["finding_count"], 0)
        recorded = self.persisted(
            self.read_checkpoint(self.start(), findings_call(UUID(empty["id"])))
        )
        self.assertEqual(recorded.state, "collecting")
        self.assertEqual(
            recorded.model_dump(mode="json")["evidence"],
            [
                {
                    "name": "get_risk_findings",
                    "assessment_id": empty["id"],
                    "finding_ids": [],
                    "has_more": False,
                }
            ],
        )

        payload = self.scan_payload(self.client, self.headers, self.publish_inventory())
        incomplete = self.create(self.client, self.headers, payload)
        self.assertGreater(incomplete["finding_count"], 1)
        assessment_id = UUID(incomplete["id"])
        with self.owner.transaction() as session:
            session.execute(
                text("""
                    DELETE FROM quantumguard.risk_findings
                    WHERE organization_id = :org AND assessment_id = :id AND position = 1
                """),
                {"org": self.alpha.organization_id, "id": assessment_id},
            )
        context = self.read_checkpoint(self.start(), CONTEXT)
        state = self.persisted(
            self.read_checkpoint(context, findings_call(assessment_id, limit=1))
        )
        self.assertEqual(
            (state.state, state.abstention_reason), ("abstained", "missing_evidence")
        )
        self.assertEqual(state.evidence, context.state.evidence)

    def test_tls_jobs_without_published_evidence_abstain(self) -> None:
        admin, headers = self.signed_in(organization_id=self.alpha.organization_id)
        grant = self.endpoint_grant(
            admin,
            headers,
            self.alpha,
            application_id=self.plan.application_id,
        )
        queued, blocked, failed = (
            self.enqueue(self.client, self.headers, grant) for _ in range(3)
        )
        self.assertTrue(
            self.run_job(failed, lambda: self.fixture | {"certificate_trust": "failed"})
        )
        self.revoke(admin, headers, grant)
        self.assertTrue(self.run_job(blocked, self.no_fixture))
        for job, expected in (
            (queued, "queued"),
            (blocked, "blocked"),
            (failed, "failed"),
        ):
            with self.subTest(status=expected):
                self.assertEqual(
                    self.read(self.client, self.headers, job)["status"], expected
                )
                context = self.read_checkpoint(self.start(), CONTEXT)
                state = self.persisted(self.read_checkpoint(context, tls_call(job)))
                self.assertEqual(
                    (state.state, state.abstention_reason),
                    ("abstained", "missing_evidence"),
                )
                self.assertEqual(state.evidence, context.state.evidence)
