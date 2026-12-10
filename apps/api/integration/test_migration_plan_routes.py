"""Exercise authenticated plan endpoints against disposable PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.agents.compatibility import install_compatibility_matrix
from app.integrations.quota import configure_quota
from app.migration_plans.contracts import MigrationPlanRevision
from app.migration_plans.store import save_revision
from integration.test_agent_checkpoints import agent_request
from integration.test_agent_knowledge import Caller
from integration.test_agent_workflow import QUOTA
from integration.test_migration_plan_store import FIXTURES, MigrationPlanStoreTestCase
from integration.test_scan_jobs import ANALYST_EMAIL

PUBLIC_PLAN_FIELDS = {
    "id",
    "tenant_id",
    "application_id",
    "repository_id",
    "snapshot_id",
    "source_run_id",
    "revision",
    "plan_hash",
    "status",
    "created_at",
    "provider",
    "corpus_version",
    "policy_version",
    "policy_sha256",
    "compatibility_matrix_version",
    "assessment_id",
    "finding_ids",
    "summary",
    "steps",
    "citations",
    "unresolved_citation_ids",
    "assumptions",
    "unknowns",
    "prerequisites",
    "compatibility_checks",
    "test_plan",
    "rollback",
    "latest_validation",
}
PUBLIC_RESULT_FIELDS = {
    "revision",
    "input_sha256",
    "recorded_at",
    "policy_version",
    "policy_sha256",
    "active_corpus_sha256",
    "active_matrix_version",
    "report",
}


class MigrationPlanRouteTests(MigrationPlanStoreTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.unconfigured = self.caller
        self.runtime_settings = self.runtime_settings.model_copy(
            update={
                "migration_plan_policy_file": FIXTURES / "reviewed-policy.v1.json",
            }
        )
        self.caller = self.signed_in(
            ANALYST_EMAIL, organization_id=self.alpha.organization_id
        )
        self.sealed = save_revision(self.request(), self.content)
        self.path = f"/api/v1/migration-plans/{self.content.plan_id}"

    @staticmethod
    def payload(sealed: MigrationPlanRevision) -> dict[str, Any]:
        return {"revision": sealed.content.revision, "plan_hash": sealed.plan_hash}

    def validation_count(self) -> object:
        with self.owner.transaction() as session:
            return session.scalar(
                text("SELECT count(*) FROM quantumguard.migration_plan_validations")
            )

    def test_read_and_concurrent_validate_return_the_same_public_result_on_replay(
        self,
    ) -> None:
        client, headers = self.caller
        initial = client.get(self.path, headers=headers)
        self.assertEqual(initial.status_code, 200, initial.text)
        draft = initial.json()
        self.assertEqual(set(draft), PUBLIC_PLAN_FIELDS)
        self.assertEqual(draft["status"], "draft")
        self.assertIsNone(draft["latest_validation"])
        self.assertEqual(draft["plan_hash"], self.sealed.plan_hash)
        self.assertEqual(draft["citations"][0]["chunk_id"], self.chunk["id"])
        self.assertEqual(draft["test_plan"][0]["id"], "check-peer")
        self.assertEqual(draft["rollback"][0]["id"], "restore-baseline")
        self.assertEqual(initial.headers["cache-control"], "private, no-store")
        self.assertEqual(self.validation_count(), 0)
        alternative = self.signed_in(
            ANALYST_EMAIL, organization_id=self.alpha.organization_id
        )
        barrier = Barrier(2)

        def submit(caller: Caller) -> dict[str, Any]:
            browser, credentials = caller
            barrier.wait(timeout=10)
            result = browser.post(
                self.path + "/validate",
                headers=credentials,
                json=self.payload(self.sealed),
            )
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.headers["cache-control"], "private, no-store")
            body = result.json()
            assert isinstance(body, dict)
            return body

        with (
            patch("app.integrations.mock_provider.MockProvider.invoke") as invoke,
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            first, second = pool.map(submit, (self.caller, alternative))
            invoke.assert_not_called()
        self.assertEqual(first, second)
        self.assertEqual(set(first), PUBLIC_RESULT_FIELDS)
        self.assertEqual(first["report"]["status"], "validated")
        self.assertEqual(first["report"]["plan_hash"], self.sealed.plan_hash)
        for section in ("format", "context", "citations", "compatibility", "safety"):
            self.assertEqual(first["report"][section]["status"], "passed")
        replay = client.post(
            self.path + "/validate", headers=headers, json=self.payload(self.sealed)
        )
        self.assertEqual(replay.status_code, 200, replay.text)
        self.assertEqual(replay.json(), first)
        read = client.get(self.path, headers=headers)
        self.assertEqual(read.status_code, 200, read.text)
        self.assertEqual(read.json()["latest_validation"], first)
        self.assertEqual(read.json()["status"], "validated")
        self.assertEqual(self.validation_count(), 1)
        for private in (
            self.chunk["text"],
            "checkpoint_revision",
            "read_plan_sha256",
            "actor_id",
            "reviewed_steps",
            "request_id",
            "token_digest",
        ):
            self.assertNotIn(private, read.text)
            self.assertNotIn(private, replay.text)

    def test_history_preserves_revision_and_filters_forged_citation_links(self) -> None:
        client, headers = self.caller
        accepted = client.post(
            self.path + "/validate", headers=headers, json=self.payload(self.sealed)
        )
        self.assertEqual(accepted.status_code, 200, accepted.text)
        (citation,) = self.content.citations
        forged = "https://untrusted.example/altered-link"
        other = self.content.model_copy(
            update={
                "revision": 2,
                "citations": (citation.model_copy(update={"canonical_url": forged}),),
            }
        )
        sealed = save_revision(self.request(), other)
        mismatch = client.post(
            self.path + "/validate",
            headers=headers,
            json=self.payload(sealed) | {"plan_hash": self.sealed.plan_hash},
        )
        self.assertEqual(
            (mismatch.status_code, mismatch.json()["code"]), (409, "revision_conflict")
        )
        before = client.get(self.path, headers=headers)
        self.assertEqual(before.status_code, 200, before.text)
        self.assertEqual(before.json()["revision"], 2)
        self.assertEqual(before.json()["citations"], [])
        self.assertEqual(before.json()["unresolved_citation_ids"], [citation.chunk_id])
        self.assertNotIn(forged, before.text)
        blocked = client.post(
            self.path + "/validate", headers=headers, json=self.payload(sealed)
        )
        self.assertEqual(blocked.status_code, 200, blocked.text)
        self.assertEqual(blocked.json()["report"]["status"], "blocked")
        self.assertEqual(
            blocked.json()["report"]["citations"]["issues"][0]["code"],
            "citation_provenance_mismatch",
        )
        self.assertNotIn(forged, blocked.text)
        historical = client.get(self.path, headers=headers, params={"revision": 1})
        self.assertEqual(historical.status_code, 200, historical.text)
        self.assertEqual(historical.json()["latest_validation"], accepted.json())
        self.assertEqual(historical.json()["plan_hash"], self.sealed.plan_hash)
        self.assertEqual(self.validation_count(), 2)

    def test_permissions_csrf_role_and_snapshot_grant_are_checked(self) -> None:
        client, headers = self.caller
        path = self.path + "/validate"
        submission = self.payload(self.sealed)
        anonymous = self.enterContext(TestClient(client.app))
        admin, admin_headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        absent_csrf = {
            name: value for name, value in headers.items() if name != "x-qg-csrf"
        }
        for reply, status, code in (
            (anonymous.get(self.path), 401, "session_required"),
            (anonymous.post(path, json=submission), 401, "session_required"),
            (
                client.post(path, headers=absent_csrf, json=submission),
                403,
                "csrf_denied",
            ),
            (
                client.post(
                    path,
                    headers=headers | {"origin": "https://other.example"},
                    json=submission,
                ),
                403,
                "origin_denied",
            ),
            (admin.get(self.path, headers=admin_headers), 404, "not_found"),
            (
                admin.post(path, headers=admin_headers, json=submission),
                404,
                "not_found",
            ),
        ):
            self.assertEqual((reply.status_code, reply.json()["code"]), (status, code))
            self.assertEqual(reply.headers["content-type"], "application/problem+json")
        self.assertEqual(self.validation_count(), 0)
        initial = client.post(path, headers=headers, json=submission)
        self.assertEqual(initial.status_code, 200, initial.text)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                    UPDATE quantumguard.authorizations SET revoked_at = now(), revoked_by = :actor
                    WHERE id = :grant
                """),
                {"actor": self.alpha.user_id, "grant": self.alpha_grant},
            )
        denied = client.post(path, headers=headers, json=submission)
        self.assertEqual(
            (denied.status_code, denied.json()["code"]), (404, "not_found")
        )
        historical = client.get(self.path, headers=headers)
        self.assertEqual(historical.json()["latest_validation"], initial.json())
        with self.owner.transaction() as session:
            session.execute(
                text("""
                    UPDATE quantumguard.memberships SET role = 'viewer'
                    WHERE organization_id = :org AND user_id = :actor
                """),
                {"org": self.alpha.organization_id, "actor": self.analyst.user_id},
            )
        read = client.get(self.path, headers=headers)
        write = client.post(path, headers=headers, json=submission)
        self.assertEqual((read.status_code, read.json()["code"]), (404, "not_found"))
        self.assertEqual(
            (write.status_code, write.json()["code"]), (403, "role_denied")
        )
        self.assertEqual(self.validation_count(), 1)

    def test_same_user_and_plan_id_are_isolated_per_organization(self) -> None:
        beta = self.beta.organization_id
        with self.owner.transaction() as session:
            session.execute(
                text(
                    "INSERT INTO quantumguard.memberships (organization_id, user_id, role) VALUES (:org, :user, 'analyst')"
                ),
                {"org": beta, "user": self.analyst.user_id},
            )
        other = self.signed_in(ANALYST_EMAIL, organization_id=beta)
        browser, headers = other
        path = self.path + "/validate"
        for reply in (
            browser.get(self.path, headers=headers),
            browser.post(path, headers=headers, json=self.payload(self.sealed)),
        ):
            self.assertEqual(
                (reply.status_code, reply.json()["code"]), (404, "not_found")
            )
        self.index(beta)
        configure_quota(self.owner, beta, QUOTA)
        install_compatibility_matrix(self.owner, beta, self.matrix)
        _, plan = self.draft(other, self.beta_grant, self.content.plan_id)
        beta_revision = save_revision(agent_request(*other), plan)
        for caller, revision in ((self.caller, self.sealed), (other, beta_revision)):
            authenticated, credentials = caller
            result = authenticated.post(
                path, headers=credentials, json=self.payload(revision)
            )
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json()["report"]["plan_hash"], revision.plan_hash)
            read = authenticated.get(self.path, headers=credentials)
            self.assertEqual(read.json()["tenant_id"], str(revision.content.tenant_id))
            self.assertEqual(read.json()["latest_validation"], result.json())
        self.assertEqual(self.validation_count(), 2)

    def test_missing_policy_and_invalid_inputs_fail_closed(self) -> None:
        browser, headers = self.unconfigured
        path = self.path + "/validate"
        submission = self.payload(self.sealed)
        unavailable = browser.post(path, headers=headers, json=submission)
        self.assertEqual(
            (unavailable.status_code, unavailable.json()["code"]),
            (503, "validation_policy_unavailable"),
        )
        self.assertEqual(browser.get(self.path, headers=headers).status_code, 200)
        for payload in (
            {},
            submission | {"revision": "1"},
            submission | {"policy": "untrusted"},
        ):
            bad = browser.post(path, headers=headers, json=payload)
            self.assertEqual(
                (bad.status_code, bad.json()["code"]), (422, "validation_error")
            )
        self.assertEqual(self.validation_count(), 0)
