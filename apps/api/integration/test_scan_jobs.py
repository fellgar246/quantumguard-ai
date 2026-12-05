from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier
from unittest import TestCase
from uuid import UUID, uuid4

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, Role, context_value
from app.database import Database
from app.main import create_app
from app.provision import configure_runtime, create_organization, create_user
from app.scan_jobs import ScanSubmission, enqueue_scan
from app.settings import Settings

SNAPSHOT = "sha256:" + "a" * 64
ADMIN_EMAIL = "scanner@fixture.example"
ANALYST_EMAIL = "analyst@fixture.example"


class ScanPersistenceTestCase(TestCase):
    def setUp(self) -> None:
        settings = Settings.from_env()
        self.assertEqual(
            (settings.db_host, settings.db_name), ("db-test", "quantumguard_test")
        )
        self.config = Config("alembic.ini")
        self.addCleanup(command.downgrade, self.config, "base")
        command.upgrade(self.config, "head")
        configure_runtime(settings)
        self.owner = Database(settings)
        self.runtime_settings = settings.model_copy(
            update={
                "db_user": "quantumguard_api",
                "db_password": SecretStr("quantumguard-runtime-local"),
            }
        )
        self.runtime = Database(self.runtime_settings)
        self.addCleanup(self.owner.engine.dispose)
        self.addCleanup(self.runtime.engine.dispose)
        self.password = str(uuid4())
        with self.owner.transaction() as session:
            actor = create_user(session, ADMIN_EMAIL, self.password)
            other = create_user(session, ANALYST_EMAIL, self.password)
            alpha = create_organization(session, "Alpha", actor)
            beta = create_organization(session, "Beta", actor)
            session.execute(
                text("""
                INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                VALUES (:org, :user, 'analyst')
            """),
                {"org": alpha, "user": other},
            )
            self.alpha = self.principal(alpha, actor, "admin")
            self.beta = self.principal(beta, actor, "admin")
            self.analyst = self.principal(alpha, other, "analyst")
            self.alpha_grant = self.add_scope(session, self.alpha, "Alpha repository")
            self.other_grant = self.add_scope(session, self.alpha, "Other repository")
            self.beta_grant = self.add_scope(session, self.beta, "Beta repository")

    def signed_in(
        self, email: str = ADMIN_EMAIL, *, organization_id: UUID | None = None
    ) -> tuple[TestClient, dict[str, str]]:
        client = self.enterContext(TestClient(create_app(self.runtime_settings)))
        origin = self.runtime_settings.browser_origin
        response = client.post(
            "/api/v1/auth/login",
            headers={"origin": origin, "x-qg-login": "1"},
            json={"email": email, "password": self.password},
        )
        self.assertEqual(response.status_code, 200, response.text)
        session = response.json()
        headers = {
            "origin": origin,
            "x-qg-workspace": session["active"]["organization_id"],
            "x-qg-csrf": session["csrf_token"],
        }
        if (
            organization_id is not None
            and str(organization_id) != headers["x-qg-workspace"]
        ):
            switched = client.post(
                "/api/v1/auth/workspace",
                headers=headers,
                json={"organization_id": str(organization_id)},
            )
            self.assertEqual(switched.status_code, 200, switched.text)
            headers["x-qg-workspace"] = str(organization_id)
            headers["x-qg-csrf"] = switched.json()["csrf_token"]
        return client, headers

    @staticmethod
    def principal(org: UUID, user: UUID, role: Role) -> Principal:
        return Principal(org, user, role, "unused", "unused", datetime.now(UTC))

    @staticmethod
    def add_scope(
        session: Session, principal: Principal, name: str, snapshot: str = SNAPSHOT
    ) -> UUID:
        grant = uuid4()
        data = {
            "org": principal.organization_id,
            "user": principal.user_id,
            "grant": grant,
            "app": uuid4(),
            "repo": uuid4(),
            "name": name,
            "snapshot": snapshot,
        }
        session.execute(
            text("""
            INSERT INTO quantumguard.applications
                (organization_id, id, name, owner, environment, criticality, sensitivity, confidentiality_until)
            VALUES (:org, :app, :name, 'Fixture team', 'lab', 'high', 'internal', DATE '2035-01-01')
        """),
            data,
        )
        session.execute(
            text("""
            INSERT INTO quantumguard.repositories (organization_id, application_id, id, name)
            VALUES (:org, :app, :repo, :name)
        """),
            data,
        )
        session.execute(
            text("""
            INSERT INTO quantumguard.authorizations
                (organization_id, application_id, id, repository_id, snapshot, granted_by, granted_at, expires_at)
            VALUES (:org, :app, :grant, :repo, :snapshot, :user, now(), now() + interval '1 hour')
        """),
            data,
        )
        return grant

    def submit(self, principal: Principal, grant: UUID, key: str) -> ScanSubmission:
        with self.runtime.transaction() as session:
            context_value(session, "organization", principal.organization_id)
            return enqueue_scan(
                session,
                principal,
                authorization_id=grant,
                idempotency_key=key,
                correlation_id=uuid4(),
            )


class ScanJobTests(ScanPersistenceTestCase):
    def submit_concurrently(self, key: str) -> tuple[ScanSubmission, ScanSubmission]:
        ready = Barrier(2)

        def submit() -> ScanSubmission:
            ready.wait(timeout=5)
            return self.submit(self.alpha, self.alpha_grant, key)

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(submit)
            second = executor.submit(submit)
            return first.result(timeout=10), second.result(timeout=10)

    def test_concurrent_replay_and_conflicts_are_atomic(self) -> None:
        first, second = self.submit_concurrently("same-submission")
        self.assertEqual(first.scan_id, second.scan_id)
        self.assertEqual({first.created, second.created}, {True, False})
        for requester, grant in (
            (self.alpha, self.other_grant),
            (self.analyst, self.alpha_grant),
        ):
            with self.assertRaises(AccessError) as conflict:
                self.submit(requester, grant, "same-submission")
            self.assertEqual(
                (conflict.exception.status, conflict.exception.code),
                (409, "idempotency_conflict"),
            )
        with self.owner.transaction() as session:
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_jobs")), 1
            )
            self.assertEqual(
                session.scalar(
                    text("SELECT count(*) FROM quantumguard.scan_idempotency")
                ),
                1,
            )
            session.execute(
                text("""
                UPDATE quantumguard.authorizations SET revoked_at = now(), revoked_by = :actor WHERE id = :grant
            """),
                {"actor": self.alpha.user_id, "grant": self.alpha_grant},
            )
        self.assertEqual(
            self.submit(self.alpha, self.alpha_grant, "same-submission"),
            ScanSubmission(first.scan_id, False),
        )
        with self.assertRaises(AccessError) as inactive:
            self.submit(self.alpha, self.alpha_grant, "new-submission")
        self.assertEqual(inactive.exception.code, "authorization_inactive")
        self.assertTrue(
            self.submit(self.alpha, self.other_grant, "new-submission").created
        )

    def test_elapsed_binding_allows_new_job_and_preserves_history(self) -> None:
        first = self.submit(self.alpha, self.alpha_grant, "reusable-key")
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_jobs SET status = 'failed', failure_code = 'scanner_failed',
                    queued_at = now() - interval '26 hours', finished_at = now() - interval '1 hour'
                WHERE id = :id
            """),
                {"id": first.scan_id},
            )
        self.assertEqual(
            self.submit(self.alpha, self.alpha_grant, "reusable-key"),
            ScanSubmission(first.scan_id, False),
        )
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_jobs SET finished_at = now() - interval '25 hours' WHERE id = :id
            """),
                {"id": first.scan_id},
            )
        replacement, replay = self.submit_concurrently("reusable-key")
        self.assertNotEqual(replacement.scan_id, first.scan_id)
        self.assertEqual(replacement.scan_id, replay.scan_id)
        self.assertEqual({replacement.created, replay.created}, {True, False})
        with self.owner.transaction() as session:
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_jobs")), 2
            )

    def test_tenant_isolation_applies_to_jobs_attempts_and_bindings(self) -> None:
        alpha = self.submit(self.alpha, self.alpha_grant, "shared-key")
        beta = self.submit(self.beta, self.beta_grant, "shared-key")
        self.assertNotEqual(alpha.scan_id, beta.scan_id)
        for grant in (self.beta_grant, uuid4()):
            with self.assertRaises(AccessError) as missing:
                self.submit(self.alpha, grant, "unavailable-grant")
            self.assertEqual(
                (missing.exception.status, missing.exception.code), (404, "not_found")
            )

        create_attempt = text("""
            INSERT INTO quantumguard.scan_attempts
                (organization_id, scan_id, id, number, status, claimed_at, lease_expires_at)
            VALUES (:org, :scan_id, :id, :number, 'running', now(), now() + interval '30 seconds')
        """)
        with self.owner.transaction() as session:
            for org, scan_id in (
                (self.alpha.organization_id, alpha.scan_id),
                (self.beta.organization_id, beta.scan_id),
            ):
                session.execute(
                    create_attempt,
                    {"org": org, "scan_id": scan_id, "id": uuid4(), "number": 1},
                )
        for scan_id, number, sqlstate in (
            (alpha.scan_id, 2, "23505"),
            (alpha.scan_id, 4, "23514"),
            (beta.scan_id, 2, "23503"),
        ):
            with (
                self.assertRaises(IntegrityError) as invalid,
                self.owner.transaction() as session,
            ):
                session.execute(
                    create_attempt,
                    {
                        "org": self.alpha.organization_id,
                        "scan_id": scan_id,
                        "id": uuid4(),
                        "number": number,
                    },
                )
            self.assertEqual(
                getattr(invalid.exception.orig, "sqlstate", None), sqlstate
            )

        with self.runtime.transaction() as session:
            context_value(session, "organization", self.alpha.organization_id)
            self.assertEqual(
                session.scalars(text("SELECT id FROM quantumguard.scan_jobs")).all(),
                [alpha.scan_id],
            )
            self.assertEqual(
                session.scalars(
                    text("SELECT scan_id FROM quantumguard.scan_attempts")
                ).all(),
                [alpha.scan_id],
            )
            self.assertEqual(
                session.scalars(
                    text("SELECT scan_id FROM quantumguard.scan_idempotency")
                ).all(),
                [alpha.scan_id],
            )
        with self.runtime.transaction() as session:
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_jobs")), 0
            )
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_attempts")),
                0,
            )
            self.assertEqual(
                session.scalar(
                    text("SELECT count(*) FROM quantumguard.scan_idempotency")
                ),
                0,
            )
        with (
            self.assertRaises(DBAPIError) as foreign,
            self.runtime.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            enqueue_scan(
                session,
                self.beta,
                authorization_id=self.beta_grant,
                idempotency_key="foreign-write",
                correlation_id=uuid4(),
            )
        self.assertEqual(getattr(foreign.exception.orig, "sqlstate", None), "42501")
        with (
            self.assertRaises(DBAPIError) as attempt,
            self.runtime.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(
                create_attempt,
                {
                    "org": self.alpha.organization_id,
                    "scan_id": alpha.scan_id,
                    "id": uuid4(),
                    "number": 2,
                },
            )
        self.assertEqual(getattr(attempt.exception.orig, "sqlstate", None), "42501")

    def test_downgrade_preserves_existing_asset_authorizations(self) -> None:
        first = self.submit(self.alpha, self.alpha_grant, "rollback-fixture")
        command.downgrade(self.config, "0003_identity_and_assets")
        with self.owner.transaction() as session:
            self.assertIsNone(
                session.scalar(text("SELECT to_regclass('quantumguard.scan_jobs')"))
            )
            self.assertEqual(
                session.scalar(
                    text("""
                SELECT snapshot FROM quantumguard.authorizations WHERE id = :id
            """),
                    {"id": self.alpha_grant},
                ),
                SNAPSHOT,
            )
        command.upgrade(self.config, "head")
        second = self.submit(self.alpha, self.alpha_grant, "rollback-fixture")
        self.assertNotEqual(first.scan_id, second.scan_id)
        self.assertTrue(second.created)
