"""Exercise immutable plan storage under real PostgreSQL role and session boundaries."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi import Request
from sqlalchemy import RowMapping, text
from sqlalchemy.exc import DBAPIError

from app.access import AccessError, authorized
from app.agents.checkpoints import Checkpoint
from app.agents.compatibility import install_compatibility_matrix
from app.agents.contracts import SearchEvidence
from app.agents.workflow import EvidencePlan, run_review, start_review
from app.integrations.quota import configure_quota
from app.migration_plans.contracts import MigrationPlanContent, canonical_plan_bytes
from app.migration_plans.safety import ValidationPolicy
from app.migration_plans.store import (
    StoredValidation,
    read_revision,
    read_validation,
    record_validation,
    save_revision,
)
from app.migration_plans.validation import (
    ValidationContext,
    ValidationReport,
    validate_plan,
)
from integration.test_agent_checkpoints import agent_request
from integration.test_agent_knowledge import (
    COMPATIBILITY_CALL,
    SEARCH_CALL,
    AgentKnowledgeTestCase,
    Caller,
)
from integration.test_agent_workflow import QUOTA
from integration.test_scan_jobs import ANALYST_EMAIL

FIXTURES = Path(__file__).parents[1] / "tests" / "fixtures" / "migration_plans"


def fixture_plan(
    complete: Checkpoint,
    policy: ValidationPolicy,
    *,
    matrix_version: str,
    plan_id: UUID,
    repository_id: UUID,
    snapshot: str,
) -> MigrationPlanContent:
    if complete.state.state != "draft_ready":
        raise ValueError("The synthetic review did not finish with a draft.")
    (search,) = (
        item for item in complete.state.evidence if isinstance(item, SearchEvidence)
    )
    baseline = json.loads((FIXTURES / "revision.v1.json").read_bytes())["content"]
    (reviewed,) = policy.reviewed_steps
    actions = reviewed.model_dump(mode="json")
    return MigrationPlanContent.model_validate_json(
        json.dumps(
            baseline
            | {
                "plan_id": str(plan_id),
                "tenant_id": str(complete.state.scope.organization_id),
                "application_id": str(complete.state.scope.application_id),
                "repository_id": str(repository_id),
                "snapshot_id": snapshot,
                "source_run_id": str(complete.state.run_id),
                "assessment_id": None,
                "finding_ids": [],
                "provider": complete.state.provider.model_dump(mode="json"),
                "policy_version": policy.version,
                "policy_sha256": policy.digest(),
                "corpus_version": search.corpus_sha256,
                "compatibility_matrix_version": matrix_version,
                "steps": [actions["step"]],
                "citations": [
                    citation.model_dump(mode="json") for citation in search.citations
                ],
                "compatibility_checks": actions["compatibility_checks"],
                "test_plan": actions["test_plan"],
                "rollback": actions["rollback"],
            }
        )
    )


class MigrationPlanStoreTestCase(AgentKnowledgeTestCase):
    def setUp(self) -> None:
        super().setUp()
        configure_quota(self.owner, None, QUOTA)
        configure_quota(self.owner, self.alpha.organization_id, QUOTA)
        self.index(self.alpha.organization_id)
        install_compatibility_matrix(
            self.owner, self.alpha.organization_id, self.matrix
        )
        self.evidence_plan = EvidencePlan.model_validate_json(
            json.dumps({"calls": [SEARCH_CALL, COMPATIBILITY_CALL]})
        )
        self.policy = ValidationPolicy.model_validate_json(
            (FIXTURES / "reviewed-policy.v1.json").read_bytes()
        )
        self.checkpoint, self.content = self.draft(
            self.caller, self.alpha_grant, uuid4()
        )

    def scope(self, grant: UUID) -> RowMapping:
        with self.owner.transaction() as session:
            return (
                session.execute(
                    text("""
                    SELECT application_id, repository_id, snapshot FROM quantumguard.authorizations
                    WHERE id = :grant
                """),
                    {"grant": grant},
                )
                .mappings()
                .one()
            )

    def draft(
        self, caller: Caller, grant: UUID, plan_id: UUID
    ) -> tuple[Checkpoint, MigrationPlanContent]:
        scope = self.scope(grant)
        run = start_review(
            agent_request(*caller),
            application_id=scope["application_id"],
            submission_id=uuid4(),
            plan=self.evidence_plan,
        )
        complete = run_review(
            agent_request(*caller), run_id=run.state.run_id, plan=self.evidence_plan
        )
        return complete, fixture_plan(
            complete,
            self.policy,
            matrix_version=self.matrix.version,
            plan_id=plan_id,
            repository_id=scope["repository_id"],
            snapshot=scope["snapshot"],
        )

    def request(self) -> Request:
        return agent_request(*self.caller)

    def validate(self, request: Request | None = None) -> StoredValidation:
        return record_validation(
            request or self.request(),
            plan_id=self.content.plan_id,
            revision=1,
            policy=self.policy,
        )


class MigrationPlanStoreTests(MigrationPlanStoreTestCase):
    def test_concurrent_revisions_and_validation_replay_keep_one_row_each(self) -> None:
        alternate = self.signed_in(
            ANALYST_EMAIL, organization_id=self.alpha.organization_id
        )
        callers = self.caller, alternate
        start = Barrier(2)

        def submit(caller: Caller) -> str:
            start.wait(timeout=10)
            return save_revision(agent_request(*caller), self.content).model_dump_json()

        with ThreadPoolExecutor(max_workers=2) as pool:
            left, right = pool.map(submit, callers)
        self.assertEqual(left, right)
        # Have both transactions compute before either inserts a validation result.
        validated = Barrier(2)

        def synchronize(
            raw: bytes | str, context: ValidationContext
        ) -> ValidationReport:
            validated.wait(timeout=10)
            return validate_plan(raw, context)

        with (
            patch("app.migration_plans.store.validate_plan", side_effect=synchronize),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            first, second = pool.map(
                lambda caller: self.validate(agent_request(*caller)), callers
            )
        self.assertEqual(first, second)
        self.assertEqual(first.report.status, "validated")
        self.assertEqual(first.inputs.checkpoint_revision, self.checkpoint.revision)
        self.assertEqual(first, self.validate())
        with self.owner.transaction() as session:
            for table in ("migration_plan_revisions", "migration_plan_validations"):
                self.assertEqual(
                    session.scalar(text(f"SELECT count(*) FROM quantumguard.{table}")),
                    1,
                )

    def test_old_revisions_and_validation_results_are_immutable(self) -> None:
        original = save_revision(self.request(), self.content)
        first = self.validate()
        conflict = self.content.model_copy(
            update={"summary": "Different immutable content."}
        )
        with self.assertRaises(AccessError) as caught:
            save_revision(self.request(), conflict)
        self.assertEqual(
            (caught.exception.status, caught.exception.code), (409, "revision_conflict")
        )
        later = conflict.model_copy(update={"revision": 3})
        with self.assertRaises(AccessError) as gap:
            save_revision(self.request(), later)
        self.assertEqual(gap.exception.code, "revision_parent_conflict")
        updated = save_revision(
            self.request(), conflict.model_copy(update={"revision": 2})
        )
        self.assertNotEqual(original.plan_hash, updated.plan_hash)
        self.assertEqual(
            read_revision(self.request(), plan_id=self.content.plan_id), updated
        )
        self.assertEqual(
            read_revision(self.request(), plan_id=self.content.plan_id, revision=1),
            original,
        )
        new_matrix = self.matrix.model_copy(update={"version": "2.0.0"})
        install_compatibility_matrix(self.owner, self.alpha.organization_id, new_matrix)
        second = self.validate()
        self.assertNotEqual(first.input_sha256, second.input_sha256)
        self.assertEqual(second.report.status, "needs_review")
        self.assertEqual(second.inputs.active_matrix_version, "2.0.0")
        self.assertEqual(second, self.validate())
        self.assertEqual(
            read_validation(
                self.request(),
                plan_id=self.content.plan_id,
                revision=1,
                input_sha256=first.input_sha256,
            ),
            first,
        )
        self.assertEqual(
            read_validation(self.request(), plan_id=self.content.plan_id, revision=1),
            second,
        )

        for table, column in (
            ("migration_plan_revisions", "content"),
            ("migration_plan_validations", "report"),
        ):
            for statement in (
                f"UPDATE quantumguard.{table} SET {column} = {column}",
                f"DELETE FROM quantumguard.{table}",
            ):
                with self.subTest(statement=statement):
                    with (
                        self.assertRaises(DBAPIError),
                        authorized(self.request()) as (session, _),
                    ):
                        session.execute(text(statement))
                    with (
                        self.assertRaises(DBAPIError) as denied,
                        self.owner.transaction() as session,
                    ):
                        session.execute(text(statement))
                    self.assertEqual(
                        getattr(denied.exception.orig, "sqlstate", None), "55000"
                    )
        with self.owner.transaction() as session:
            raw = session.scalar(
                text(
                    "SELECT content FROM quantumguard.migration_plan_revisions WHERE revision = 1"
                )
            )
            self.assertEqual(raw, canonical_plan_bytes(original.content))
        with (
            self.assertRaises(DBAPIError) as truncated,
            self.owner.transaction() as session,
        ):
            session.execute(
                text("""
                TRUNCATE quantumguard.migration_plan_revisions,
                    quantumguard.migration_plan_validations,
                    quantumguard.approval_requests, quantumguard.approval_events,
                    quantumguard.remediations, quantumguard.remediation_events
            """)
            )
        self.assertEqual(getattr(truncated.exception.orig, "sqlstate", None), "55000")
        with (
            self.assertRaises(DBAPIError) as bad_hash,
            self.owner.transaction() as session,
        ):
            session.execute(
                text("""
                INSERT INTO quantumguard.migration_plan_revisions
                    (organization_id, plan_id, revision, application_id, source_run_id,
                     repository_id, snapshot, content, plan_hash)
                SELECT organization_id, plan_id, 3, application_id, source_run_id,
                    repository_id, snapshot, content, 'sha256:' || repeat('0', 64)
                FROM quantumguard.migration_plan_revisions WHERE revision = 2
            """)
            )
        self.assertEqual(getattr(bad_hash.exception.orig, "sqlstate", None), "23514")

    def test_validation_rechecks_the_snapshot_grant_before_serving_a_replay(
        self,
    ) -> None:
        original = save_revision(self.request(), self.content)
        earlier = self.validate()
        with self.owner.transaction() as session:
            session.execute(
                text("""
                    UPDATE quantumguard.authorizations SET revoked_at = now(), revoked_by = :actor
                    WHERE id = :grant
                """),
                {"actor": self.alpha.user_id, "grant": self.alpha_grant},
            )
        with self.assertRaises(AccessError) as denied:
            self.validate()
        self.assertEqual(denied.exception.status, 404)
        self.assertEqual(
            read_revision(self.request(), plan_id=self.content.plan_id), original
        )
        self.assertEqual(
            read_validation(self.request(), plan_id=self.content.plan_id, revision=1),
            earlier,
        )

    def test_same_actor_across_organizations_cannot_read_or_write_foreign_records(
        self,
    ) -> None:
        original = save_revision(self.request(), self.content)
        first = self.validate()
        beta = self.beta.organization_id
        with self.owner.transaction() as session:
            session.execute(
                text(
                    "INSERT INTO quantumguard.memberships (organization_id, user_id, role) VALUES (:org, :user, 'analyst')"
                ),
                {"org": beta, "user": self.analyst.user_id},
            )
        other = self.signed_in(ANALYST_EMAIL, organization_id=beta)
        plan_id = self.content.plan_id
        with self.assertRaises(AccessError) as missing:
            read_revision(agent_request(*other), plan_id=plan_id)
        self.assertEqual(missing.exception.status, 404)
        with self.assertRaises(AccessError) as missing:
            read_validation(agent_request(*other), plan_id=plan_id, revision=1)
        self.assertEqual(missing.exception.status, 404)
        with self.assertRaises(AccessError) as missing:
            self.validate(agent_request(*other))
        self.assertEqual(missing.exception.status, 404)
        with self.assertRaises(AccessError) as missing:
            save_revision(agent_request(*other), self.content)
        self.assertEqual(missing.exception.status, 404)
        self.index(beta)
        configure_quota(self.owner, beta, QUOTA)
        install_compatibility_matrix(self.owner, beta, self.matrix)
        _, own = self.draft(other, self.beta_grant, plan_id)
        copied_run = own.model_copy(
            update={"source_run_id": self.checkpoint.state.run_id}
        )
        with self.assertRaises(AccessError) as missing:
            save_revision(agent_request(*other), copied_run)
        self.assertEqual(missing.exception.status, 404)
        saved = save_revision(agent_request(*other), own)
        result = record_validation(
            agent_request(*other), plan_id=plan_id, revision=1, policy=self.policy
        )
        self.assertNotEqual(saved.plan_hash, original.plan_hash)
        self.assertEqual(result.report.status, "validated")
        self.assertNotEqual(result.report.plan_hash, first.report.plan_hash)
        for caller, expected in ((self.caller, original), (other, saved)):
            with authorized(agent_request(*caller)) as (session, _):
                for table in ("migration_plan_revisions", "migration_plan_validations"):
                    self.assertEqual(
                        session.execute(
                            text(f"SELECT plan_hash FROM quantumguard.{table}")
                        )
                        .scalars()
                        .all(),
                        [expected.plan_hash],
                    )
