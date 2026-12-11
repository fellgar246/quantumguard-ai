"""Exercise approval requests, decisions, revocation and claims in disposable PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from threading import Barrier
from typing import Any
from unittest.mock import patch
from uuid import UUID, uuid4

from sqlalchemy import RowMapping, text
from sqlalchemy.exc import DBAPIError

from app.access import AccessError, authorized
from app.agents.compatibility import install_compatibility_matrix
from app.approvals.contracts import (
    ApprovalClaim,
    binding_hash,
    canonical_binding_bytes,
    parse_binding,
)
from app.approvals.store import claim_approval
from app.migration_plans.store import save_revision
from app.provision import create_user
from integration.test_agent_checkpoints import agent_request
from integration.test_agent_knowledge import Caller
from integration.test_migration_plan_store import FIXTURES, MigrationPlanStoreTestCase
from integration.test_scan_jobs import ADMIN_EMAIL, ANALYST_EMAIL

SECOND_ADMIN_EMAIL = "second-admin@fixture.example"
VIEWER_EMAIL = "viewer@fixture.example"
REASON = "Reviewed the bound revision, evidence, tests and rollback."


class ApprovalTestCase(MigrationPlanStoreTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.runtime_settings = self.runtime_settings.model_copy(
            update={"migration_plan_policy_file": FIXTURES / "reviewed-policy.v1.json"}
        )
        org = self.alpha.organization_id
        with self.owner.transaction() as session:
            for email, role in ((SECOND_ADMIN_EMAIL, "admin"), (VIEWER_EMAIL, "viewer")):
                user = create_user(session, email, self.password)
                session.execute(
                    text("""
                    INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                    VALUES (:org, :user, :role)
                """),
                    {"org": org, "user": user, "role": role},
                )
        self.requester = self.signed_in(ANALYST_EMAIL, organization_id=org)
        self.reviewer = self.signed_in(ADMIN_EMAIL, organization_id=org)
        self.second = self.signed_in(SECOND_ADMIN_EMAIL, organization_id=org)
        self.viewer = self.signed_in(VIEWER_EMAIL, organization_id=org)
        self.sealed = save_revision(agent_request(*self.requester), self.content)
        self.plan_path = f"/api/v1/migration-plans/{self.content.plan_id}"

    def validate_http(self, caller: Caller | None = None) -> Any:
        client, headers = caller or self.requester
        response = client.post(
            self.plan_path + "/validate",
            headers=headers,
            json={"revision": self.sealed.content.revision, "plan_hash": self.sealed.plan_hash},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["report"]["status"], "validated")
        return response.json()

    def ask(
        self, caller: Caller | None = None, **overrides: object
    ) -> tuple[int, dict[str, Any]]:
        client, headers = caller or self.requester
        body = {
            "revision": self.sealed.content.revision,
            "plan_hash": self.sealed.plan_hash,
            "reason": "Ready for an independent review.",
        } | overrides
        response = client.post(
            self.plan_path + "/approval-requests", headers=headers, json=body
        )
        payload = response.json()
        assert isinstance(payload, dict)
        return response.status_code, payload

    def requested(self, caller: Caller | None = None, **overrides: object) -> dict[str, Any]:
        status, body = self.ask(caller, **overrides)
        self.assertEqual(status, 201, body)
        return body

    def act(
        self,
        caller: Caller,
        approval: dict[str, Any],
        action: str = "decision",
        **overrides: object,
    ) -> tuple[int, dict[str, Any]]:
        client, headers = caller
        body: dict[str, object] = {
            "reason": REASON,
            "binding_sha256": approval["binding_sha256"],
        }
        if action == "decision":
            body["outcome"] = "approved"
        response = client.post(
            f"/api/v1/approvals/{approval['id']}/{action}",
            headers=headers,
            json=body | overrides,
        )
        payload = response.json()
        assert isinstance(payload, dict)
        return response.status_code, payload

    def read(self, caller: Caller, approval_id: str) -> tuple[int, dict[str, Any]]:
        client, headers = caller
        response = client.get(f"/api/v1/approvals/{approval_id}", headers=headers)
        payload = response.json()
        assert isinstance(payload, dict)
        return response.status_code, payload

    def events(self, approval_id: str) -> list[str]:
        with self.owner.transaction() as session:
            return list(
                session.execute(
                    text("""
                    SELECT kind FROM quantumguard.approval_events
                    WHERE approval_id = :id ORDER BY occurred_at, kind
                """),
                    {"id": approval_id},
                ).scalars()
            )

    def audits(self, approval_id: str) -> list[RowMapping]:
        with self.owner.transaction() as session:
            return list(
                session.execute(
                    text("""
                    SELECT event_type, outcome, actor_id, organization_id
                    FROM quantumguard.audit_events WHERE resource_id = :id
                    ORDER BY occurred_at, event_type
                """),
                    {"id": approval_id},
                ).mappings()
            )

    def claim(self, caller: Caller, approval: dict[str, Any]) -> ApprovalClaim:
        request = agent_request(*caller)
        request.state.correlation_id = str(uuid4())
        return claim_approval(
            request,
            approval_id=UUID(approval["id"]),
            expected_binding=approval["binding_sha256"],
            policy=self.policy,
        )

    def denied(self, response: tuple[int, dict[str, Any]], status: int, code: str) -> None:
        self.assertEqual((response[0], response[1].get("code")), (status, code), response[1])


class ApprovalLifecycleTests(ApprovalTestCase):
    def test_independent_approval_binds_the_exact_revision_and_claims_once(self) -> None:
        validation = self.validate_http()
        with patch("app.integrations.mock_provider.MockProvider.invoke") as invoke:
            approval = self.requested(expires_in_hours=24)
            invoke.assert_not_called()
        binding = approval["binding"]
        self.assertEqual(approval["status"], "pending")
        self.assertEqual(approval["stale_reasons"], [])
        self.assertFalse(approval["external_effect"])
        self.assertEqual(binding["tenant_id"], str(self.alpha.organization_id))
        self.assertEqual(binding["plan_hash"], self.sealed.plan_hash)
        self.assertEqual(binding["snapshot_id"], self.content.snapshot_id)
        self.assertEqual(binding["repository_id"], str(self.content.repository_id))
        self.assertEqual(binding["validation_sha256"], validation["input_sha256"])
        self.assertEqual(binding["policy_sha256"], self.policy.digest())
        self.assertEqual(binding["requested_by"], str(self.analyst.user_id))
        self.assertEqual(
            {target["id"] for target in binding["targets"]},
            {step.target.id for step in self.content.steps},
        )
        self.assertEqual(approval["permissions"]["decide_denial"], "role_denied")
        self.assertTrue(approval["permissions"]["revoke"])
        with self.owner.transaction() as session:
            raw = session.scalar(
                text("SELECT binding FROM quantumguard.approval_requests WHERE id = :id"),
                {"id": approval["id"]},
            )
        self.assertEqual(binding_hash(parse_binding(raw)), approval["binding_sha256"])

        status, review = self.read(self.reviewer, approval["id"])
        self.assertEqual(status, 200, review)
        self.assertEqual(review["permissions"], {"decide": True, "decide_denial": None, "revoke": True})
        counts = self.effect_counts()
        with patch("app.integrations.mock_provider.MockProvider.invoke") as invoke:
            status, decided = self.act(self.reviewer, approval)
            invoke.assert_not_called()
        self.assertEqual(status, 200, decided)
        self.assertEqual(decided["status"], "approved")
        self.assertEqual(decided["decision"]["outcome"], "approved")
        self.assertEqual(decided["decision"]["reviewer_id"], str(self.alpha.user_id))
        self.assertEqual(decided["decision"]["reason"], REASON)
        self.assertEqual(decided["binding_sha256"], approval["binding_sha256"])
        self.assertIsNone(decided["claim"])
        self.assertEqual(self.effect_counts(), counts)

        self.denied(self.act(self.second, approval), 409, "approval_closed")
        claim = self.claim(self.requester, approval)
        with self.assertRaises(AccessError) as again:
            self.claim(self.reviewer, approval)
        self.assertEqual((again.exception.status, again.exception.code), (409, "approval_claimed"))
        status, claimed = self.read(self.requester, approval["id"])
        self.assertEqual(claimed["claim"]["claimed_by"], str(self.analyst.user_id))
        self.assertEqual(
            datetime.fromisoformat(claimed["claim"]["claimed_at"]), claim.claimed_at
        )
        self.assertEqual(self.events(approval["id"]), ["approved", "claimed"])
        self.assertEqual(self.effect_counts(), counts)
        self.assertEqual(
            [(row["event_type"], row["outcome"]) for row in self.audits(approval["id"])],
            [
                ("approval.requested", "success"),
                ("approval.decided", "success"),
                ("approval_closed", "denied"),
                ("approval.claimed", "success"),
            ],
        )

    def effect_counts(self) -> tuple[object, ...]:
        with self.owner.transaction() as session:
            return tuple(
                session.scalar(text(f"SELECT count(*) FROM quantumguard.{table}"))
                for table in (
                    "scan_jobs",
                    "agent_runs",
                    "provider_invocations",
                    "migration_plan_revisions",
                    "migration_plan_validations",
                )
            )

    def test_requester_reviewer_and_viewer_eligibility_is_enforced(self) -> None:
        self.denied(self.ask(), 409, "validation_required")
        self.validate_http()
        self.denied(self.ask(self.viewer), 403, "role_denied")
        self.denied(self.ask(self.reviewer), 404, "not_found")
        self.denied(self.ask(plan_hash="sha256:" + "0" * 64), 409, "revision_conflict")
        self.denied(self.ask(revision=2), 404, "not_found")
        self.denied(self.ask(reason="   "), 422, "validation_error")
        self.denied(self.ask(expires_in_hours=73), 422, "validation_error")
        approval = self.requested()
        self.denied(self.ask(), 409, "approval_active")
        self.denied(self.act(self.requester, approval), 403, "role_denied")
        self.denied(self.act(self.viewer, approval), 403, "role_denied")
        self.denied(self.read(self.viewer, approval["id"]), 403, "role_denied")
        self.denied(
            self.act(self.second, approval, binding_sha256="sha256:" + "1" * 64),
            409,
            "approval_conflict",
        )
        self.denied(self.act(self.second, approval, "revoke", reason=""), 422, "validation_error")
        status, rejected = self.act(self.second, approval, outcome="rejected")
        self.assertEqual((status, rejected["status"]), (200, "rejected"))
        self.assertEqual(rejected["decision"]["reviewer_id"], str(self.second_id()))
        self.denied(self.act(self.reviewer, approval, "revoke"), 409, "approval_closed")
        with self.assertRaises(AccessError) as unclaimed:
            self.claim(self.reviewer, approval)
        self.assertEqual(unclaimed.exception.code, "approval_closed")
        withdrawn_request = self.requested()
        status, withdrawn = self.act(self.requester, withdrawn_request, "revoke")
        self.assertEqual((status, withdrawn["status"]), (200, "revoked"))
        self.assertEqual(withdrawn["revocation"]["revoked_by"], str(self.analyst.user_id))
        self.denied(self.act(self.reviewer, withdrawn_request), 409, "approval_closed")
        denied = {
            (row["event_type"], row["actor_id"])
            for row in self.audits(approval["id"])
            if row["outcome"] == "denied"
        }
        self.assertIn(("role_denied", self.analyst.user_id), denied)
        self.assertIn(("approval_conflict", self.second_id()), denied)

        # An administrator who authored the plan cannot review their own request.
        _, own_content = self.draft(self.reviewer, self.alpha_grant, uuid4())
        own = save_revision(agent_request(*self.reviewer), own_content)
        self.sealed = own
        self.plan_path = f"/api/v1/migration-plans/{own_content.plan_id}"
        self.validate_http(self.reviewer)
        self.denied(self.ask(self.requester), 404, "not_found")
        own_request = self.requested(self.reviewer)
        self.assertEqual(own_request["permissions"]["decide_denial"], "self_review_denied")
        self.denied(self.act(self.reviewer, own_request), 403, "self_review_denied")
        status, view = self.read(self.requester, own_request["id"])
        self.assertEqual((status, view["plan"]["plan_hash"]), (200, own.plan_hash))
        self.assertEqual(view["permissions"]["decide_denial"], "role_denied")
        self.assertFalse(view["permissions"]["revoke"])
        self.denied(self.act(self.requester, own_request, "revoke"), 403, "role_denied")
        self.assertEqual(self.events(own_request["id"]), [])
        self.assertIn(
            ("self_review_denied", "denied", self.alpha.user_id),
            {
                (row["event_type"], row["outcome"], row["actor_id"])
                for row in self.audits(own_request["id"])
            },
        )
        status, approved = self.act(self.second, own_request)
        self.assertEqual((status, approved["status"]), (200, "approved"))

    def second_id(self) -> UUID:
        with self.owner.transaction() as session:
            return UUID(
                str(
                    session.scalar(
                        text("SELECT id FROM quantumguard.users WHERE email = :email"),
                        {"email": SECOND_ADMIN_EMAIL},
                    )
                )
            )

    def test_foreign_organizations_cannot_read_decide_revoke_or_claim(self) -> None:
        self.validate_http()
        approval = self.requested()
        beta = self.beta.organization_id
        with self.owner.transaction() as session:
            session.execute(
                text("""
                INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                VALUES (:org, :user, 'analyst')
            """),
                {"org": beta, "user": self.analyst.user_id},
            )
        foreign_admin = self.signed_in(ADMIN_EMAIL, organization_id=beta)
        foreign_analyst = self.signed_in(ANALYST_EMAIL, organization_id=beta)
        for caller in (foreign_admin, foreign_analyst):
            self.denied(self.read(caller, approval["id"]), 404, "not_found")
            self.denied(self.act(caller, approval), 404, "not_found")
            self.denied(self.act(caller, approval, "revoke"), 404, "not_found")
            with self.assertRaises(AccessError) as missing:
                self.claim(caller, approval)
            self.assertEqual(missing.exception.status, 404)
            client, headers = caller
            listed = client.get("/api/v1/approvals", headers=headers)
            self.assertEqual((listed.status_code, listed.json()["items"]), (200, []))
            self.denied(self.ask(caller), 404, "not_found")
        with self.assertRaises(DBAPIError), authorized(agent_request(*foreign_admin)) as (session, _):
            session.execute(
                text("""
                INSERT INTO quantumguard.approval_events
                    (organization_id, approval_id, kind, binding_sha256, actor_id, reason)
                VALUES (:org, :id, 'approved', :binding, :actor, 'Cross-tenant attempt')
            """),
                {
                    "org": self.alpha.organization_id,
                    "id": approval["id"],
                    "binding": approval["binding_sha256"],
                    "actor": self.alpha.user_id,
                },
            )
        self.assertEqual(self.events(approval["id"]), [])
        for row in self.audits(approval["id"]):
            self.assertEqual(row["organization_id"], self.alpha.organization_id)

    def test_changed_revision_evidence_or_scope_makes_the_binding_stale(self) -> None:
        self.validate_http()
        approval = self.requested()
        status, decided = self.act(self.reviewer, approval)
        self.assertEqual((status, decided["status"]), (200, "approved"))
        revised = save_revision(
            agent_request(*self.requester),
            self.content.model_copy(update={"revision": 2, "summary": "A later revision."}),
        )
        status, view = self.read(self.requester, approval["id"])
        self.assertEqual(
            (view["status"], view["stale_reasons"]), ("approved", ["revision_superseded"])
        )
        with self.assertRaises(AccessError) as stale:
            self.claim(self.requester, approval)
        self.assertEqual((stale.exception.status, stale.exception.code), (409, "approval_stale"))
        self.denied(self.ask(), 409, "revision_stale")
        status, revoked = self.act(self.reviewer, approval, "revoke")
        self.assertEqual(
            (status, revoked["status"], revoked["stale_reasons"]), (200, "revoked", [])
        )
        self.assertEqual(self.events(approval["id"]), ["approved", "revoked"])

        self.sealed = revised
        self.validate_http()
        latest = self.requested()
        self.assertEqual(latest["binding"]["revision"], 2)
        new_matrix = self.matrix.model_copy(update={"version": "2.0.0"})
        install_compatibility_matrix(self.owner, self.alpha.organization_id, new_matrix)
        status, view = self.read(self.reviewer, latest["id"])
        self.assertEqual(
            (view["status"], view["stale_reasons"]), ("pending", ["validation_outdated"])
        )
        self.assertEqual(view["permissions"]["decide_denial"], "approval_stale")
        self.denied(self.act(self.reviewer, latest), 409, "approval_stale")
        self.denied(self.act(self.reviewer, latest, outcome="rejected"), 409, "approval_stale")
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.authorizations SET revoked_at = now(), revoked_by = :actor
                WHERE id = :grant
            """),
                {"actor": self.alpha.user_id, "grant": self.alpha_grant},
            )
        status, view = self.read(self.reviewer, latest["id"])
        self.assertEqual(view["stale_reasons"], ["scope_unavailable", "validation_outdated"])
        self.runtime_settings = self.runtime_settings.model_copy(
            update={"migration_plan_policy_file": None}
        )
        no_policy = self.signed_in(ADMIN_EMAIL, organization_id=self.alpha.organization_id)
        status, view = self.read(no_policy, latest["id"])
        self.assertEqual(view["stale_reasons"], ["scope_unavailable", "policy_unavailable"])
        self.assertEqual(self.events(latest["id"]), [])

    def test_expired_requests_and_approvals_have_no_authority(self) -> None:
        self.validate_http()
        approval = self.requested()
        status, approved = self.act(self.reviewer, approval)
        self.assertEqual(status, 200, approved)
        self.age(approval)
        pending = self.requested()
        self.age(pending)
        status, view = self.read(self.reviewer, approval["id"])
        self.assertEqual((view["status"], view["stale_reasons"]), ("expired", []))
        self.assertFalse(view["permissions"]["revoke"])
        self.denied(self.act(self.second, pending), 409, "approval_closed")
        self.denied(self.act(self.reviewer, approval, "revoke"), 409, "approval_closed")
        with self.assertRaises(AccessError) as expired:
            self.claim(self.requester, approval)
        self.assertEqual(expired.exception.code, "approval_closed")
        for kind, approval_id, actor in (
            ("approved", pending["id"], self.second),
            ("claimed", approval["id"], self.requester),
        ):
            with self.subTest(kind=kind):
                with (
                    self.assertRaises(DBAPIError) as closed,
                    authorized(agent_request(*actor)) as (session, principal),
                ):
                    session.execute(
                        text("""
                        INSERT INTO quantumguard.approval_events
                            (organization_id, approval_id, kind, binding_sha256, actor_id, reason)
                        SELECT organization_id, id, :kind, binding_sha256, :actor,
                            CASE WHEN :kind = 'claimed' THEN NULL ELSE 'Late decision' END
                        FROM quantumguard.approval_requests WHERE id = :id
                    """),
                        {"kind": kind, "actor": principal.user_id, "id": approval_id},
                    )
                self.assertEqual(getattr(closed.exception.orig, "sqlstate", None), "55000")
        fresh = self.requested()
        self.assertEqual(fresh["status"], "pending")

    def age(self, approval: dict[str, Any]) -> None:
        """Move a request and its facts two days into the past without the API."""
        approval_id = approval["id"]
        with self.owner.transaction() as session:
            session.execute(text("SET LOCAL session_replication_role = replica"))
            row = session.execute(
                text("SELECT binding FROM quantumguard.approval_requests WHERE id = :id"),
                {"id": approval_id},
            ).scalar_one()
            binding = parse_binding(row)
            shift = timedelta(days=2)
            aged = binding.model_copy(
                update={
                    "requested_at": binding.requested_at - shift,
                    "expires_at": binding.expires_at - shift,
                }
            )
            raw = canonical_binding_bytes(aged)
            session.execute(
                text("""
                UPDATE quantumguard.approval_requests SET binding = :binding,
                    binding_sha256 = :hash, requested_at = :requested, expires_at = :expires
                WHERE id = :id
            """),
                {
                    "binding": raw,
                    "hash": binding_hash(aged),
                    "requested": aged.requested_at,
                    "expires": aged.expires_at,
                    "id": approval_id,
                },
            )
            session.execute(
                text("""
                UPDATE quantumguard.approval_events SET binding_sha256 = :hash
                WHERE approval_id = :id
            """),
                {"hash": binding_hash(aged), "id": approval_id},
            )
        approval["binding_sha256"] = binding_hash(aged)

    def test_simultaneous_decisions_and_claims_record_at_most_one_fact(self) -> None:
        self.validate_http()
        approval = self.requested()
        start = Barrier(2)

        def decide(arguments: tuple[Caller, str]) -> tuple[int, str]:
            caller, outcome = arguments
            start.wait(timeout=10)
            status, body = self.act(caller, approval, outcome=outcome)
            return status, body.get("code") or body["status"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = sorted(
                pool.map(decide, ((self.reviewer, "approved"), (self.second, "rejected")))
            )
        self.assertEqual([status for status, _ in results], [200, 409])
        self.assertEqual(results[1][1], "approval_closed")
        self.assertEqual(len(self.events(approval["id"])), 1)
        if results[0][1] == "rejected":
            approval = self.requested()
            status, body = self.act(self.reviewer, approval)
            self.assertEqual(status, 200, body)
        claimers = (self.requester, self.second, self.reviewer)
        claim_start = Barrier(len(claimers))

        def claim(caller: Caller) -> str:
            claim_start.wait(timeout=10)
            try:
                self.claim(caller, approval)
            except AccessError as error:
                return error.code
            return "claimed"

        with ThreadPoolExecutor(max_workers=len(claimers)) as pool:
            outcomes = sorted(pool.map(claim, claimers))
        self.assertEqual(outcomes, ["approval_claimed", "approval_claimed", "claimed"])
        self.assertEqual(self.events(approval["id"]), ["approved", "claimed"])

        revoked = self.requested_after_revoke(approval)
        revoke_start = Barrier(2)

        def race(action: str) -> str:
            revoke_start.wait(timeout=10)
            if action == "claim":
                try:
                    self.claim(self.requester, revoked)
                except AccessError as error:
                    return error.code
                return "claimed"
            _, body = self.act(self.reviewer, revoked, "revoke")
            return str(body.get("code") or body["status"])

        with ThreadPoolExecutor(max_workers=2) as pool:
            claimed, revocation = pool.map(race, ("claim", "revoke"))
        self.assertEqual(revocation, "revoked")
        kinds = self.events(revoked["id"])
        # The claim either won before the revocation or was denied after it.
        self.assertIn(claimed, {"claimed", "approval_closed"})
        self.assertEqual("claimed" in kinds, claimed == "claimed")
        self.assertEqual(kinds[-1], "revoked")

    def requested_after_revoke(self, approval: dict[str, Any]) -> dict[str, Any]:
        status, body = self.act(self.reviewer, approval, "revoke")
        self.assertEqual((status, body["status"]), (200, "revoked"))
        fresh = self.requested()
        status, body = self.act(self.second, fresh)
        self.assertEqual(status, 200, body)
        return fresh

    def test_records_are_append_only_and_actors_cannot_be_forged(self) -> None:
        self.validate_http()
        approval = self.requested()
        for table in ("approval_requests", "approval_events"):
            for statement in (
                f"UPDATE quantumguard.{table} SET organization_id = organization_id",
                f"DELETE FROM quantumguard.{table}",
                f"TRUNCATE quantumguard.{table} CASCADE",
            ):
                with self.subTest(statement=statement):
                    with self.assertRaises(DBAPIError), authorized(agent_request(*self.reviewer)) as (session, _):
                        session.execute(text(statement))
                    with self.assertRaises(DBAPIError) as denied, self.owner.transaction() as session:
                        session.execute(text(statement))
                    self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "55000")
        insert = text("""
            INSERT INTO quantumguard.approval_events
                (organization_id, approval_id, kind, binding_sha256, actor_id, reason)
            VALUES (:org, :id, 'approved', :binding, :actor, 'Forged decision')
        """)
        values = {
            "org": self.alpha.organization_id,
            "id": approval["id"],
            "binding": approval["binding_sha256"],
        }
        for caller, actor, sqlstate in (
            (self.requester, self.alpha.user_id, "42501"),
            (self.reviewer, self.analyst.user_id, "42501"),
        ):
            with self.subTest(actor=str(actor)):
                with self.assertRaises(DBAPIError) as forged, authorized(agent_request(*caller)) as (session, _):
                    session.execute(insert, values | {"actor": actor})
                self.assertEqual(getattr(forged.exception.orig, "sqlstate", None), sqlstate)
        with self.assertRaises(DBAPIError) as own, authorized(agent_request(*self.requester)) as (session, principal):
            session.execute(insert, values | {"actor": principal.user_id})
        self.assertEqual(getattr(own.exception.orig, "sqlstate", None), "42501")
        with self.assertRaises(DBAPIError) as bad_hash, self.owner.transaction() as session:
            session.execute(text("SET LOCAL session_replication_role = replica"))
            session.execute(
                text("""
                INSERT INTO quantumguard.approval_requests
                    SELECT organization_id, :id, plan_id, revision, source_run_id, plan_hash,
                        application_id, repository_id, snapshot, validation_sha256, binding,
                        'sha256:' || repeat('0', 64), reason, requested_by, requested_at, expires_at
                    FROM quantumguard.approval_requests LIMIT 1
            """),
                {"id": uuid4()},
            )
        self.assertEqual(getattr(bad_hash.exception.orig, "sqlstate", None), "23514")
        self.assertEqual(self.events(approval["id"]), [])

    def test_queue_lists_filters_and_pages_newest_first(self) -> None:
        self.validate_http()
        first = self.requested()
        self.act(self.reviewer, first, outcome="rejected")
        second = self.requested()
        client, headers = self.reviewer
        page = client.get("/api/v1/approvals", headers=headers, params={"limit": 1})
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(page.headers["cache-control"], "private, no-store")
        body = page.json()
        self.assertEqual([item["id"] for item in body["items"]], [second["id"]])
        self.assertEqual(body["items"][0]["status"], "pending")
        self.assertNotIn("binding", body["items"][0])
        following = client.get(
            "/api/v1/approvals", headers=headers, params={"limit": 1, "cursor": body["next_cursor"]}
        )
        self.assertEqual([item["id"] for item in following.json()["items"]], [first["id"]])
        self.assertIsNone(following.json()["next_cursor"])
        rejected = client.get("/api/v1/approvals", headers=headers, params={"status": "rejected"})
        self.assertEqual([item["id"] for item in rejected.json()["items"]], [first["id"]])
        mismatched = client.get(
            "/api/v1/approvals",
            headers=headers,
            params={"status": "pending", "cursor": body["next_cursor"]},
        )
        self.assertEqual((mismatched.status_code, mismatched.json()["code"]), (422, "invalid_cursor"))
        viewer, viewer_headers = self.viewer
        self.assertEqual(viewer.get("/api/v1/approvals", headers=viewer_headers).status_code, 403)
        for private in ("token_digest", "csrf", "password", self.chunk["text"]):
            self.assertNotIn(private, page.text)
