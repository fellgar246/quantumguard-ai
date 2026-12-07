import json
import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.access import Principal, context_value
from app.database import Database
from app.provision import configure_login
from app.settings import Settings
from app.tls_evidence import TLSEvidence
from app.tls_worker import run_fixture_job
from integration.test_scan_jobs import ANALYST_EMAIL, ScanPersistenceTestCase

PROFILE = "tls13-x25519mlkem768-v1"
ROUTE = "/api/v1/tls-scans"


def hybrid_fixture() -> TLSEvidence:
    path = os.environ.get("QG_TLS_FIXTURE_EVENTS")
    if path is not None:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            event = json.loads(line)
            if event.get(
                "Test"
            ) == "TestLoopbackEvidence/hybrid" and "tls-evidence " in event.get(
                "Output", ""
            ):
                document: TLSEvidence = json.loads(
                    event["Output"].split("tls-evidence ", maxsplit=1)[1]
                )
                return document
        raise ValueError("Missing hybrid loopback evidence in the fixture run.")

    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    return {
        "schema_version": "1",
        "source": "fixture",
        "observed_at": now,
        "profile_id": PROFILE,
        "trust_bundle_id": "sha256:" + "a" * 64,
        "runtime": "go1.26.11",
        "outcome": "verified",
        "reason": None,
        "negotiation": {
            "protocol": "TLS 1.3",
            "cipher_suite": "TLS_AES_128_GCM_SHA256",
            "group": {"id": 4588, "name": "X25519MLKEM768"},
        },
        "key_establishment": "confirmed_hybrid",
        "profile_capability": "confirmed",
        "certificate_trust": "verified",
        "server_identity": "verified",
        "handshake_authentication": "unknown",
        "certificate_chain": [
            {"signature_algorithm": "Ed25519", "not_before": now, "not_after": now}
        ],
    }


class TLSScanTestCase(ScanPersistenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        settings = Settings.from_env()
        password = str(uuid4())
        role = "quantumguard_tls_worker"
        configure_login(settings, role, password)
        self.worker_settings = settings.model_copy(
            update={"db_user": role, "db_password": SecretStr(password)}
        )
        self.worker = Database(self.worker_settings)
        self.addCleanup(self.worker.engine.dispose)
        self.fixture = hybrid_fixture()

    def endpoint_grant(
        self,
        client: TestClient,
        headers: dict[str, str],
        principal: Principal,
        *,
        application_id: UUID | None = None,
        bind: bool = True,
        host: str = "service.test",
        port: int = 8443,
        profile: str = PROFILE,
        trust_bundle: str | None = None,
    ) -> dict[str, str]:
        application = application_id
        if application is None:
            with self.owner.transaction() as session:
                application = session.scalar(
                    text("""
                    SELECT id FROM quantumguard.applications WHERE organization_id = :org ORDER BY id LIMIT 1
                """),
                    {"org": principal.organization_id},
                )
        self.assertIsNotNone(application)
        endpoint = client.post(
            f"/api/v1/applications/{application}/endpoints",
            headers=headers,
            json={"host": host, "port": port},
        )
        self.assertEqual(endpoint.status_code, 201, endpoint.text)
        endpoint_id = endpoint.json()["id"]
        authorization = client.post(
            "/api/v1/authorizations",
            headers=headers,
            json={
                "application_id": str(application),
                "scope": {"kind": "endpoint", "endpoint_id": endpoint_id},
                "expires_at": "2035-01-01T00:00:00Z",
            },
        )
        self.assertEqual(authorization.status_code, 201, authorization.text)
        payload = {
            "application_id": str(application),
            "endpoint_id": endpoint_id,
            "authorization_id": authorization.json()["id"],
            "profile_id": profile,
        }
        if bind:
            with self.owner.transaction() as session:
                session.execute(
                    text("""
                    INSERT INTO quantumguard.tls_fixture_scopes (
                        organization_id, id, authorization_id, application_id, endpoint_id, authorization_expires_at,
                        host, port, address, profile_id, trust_bundle_id, policy_revision
                    ) SELECT organization_id, gen_random_uuid(), id, application_id, endpoint_id, expires_at,
                             :host, :port, '127.0.0.1', :profile_id, :bundle, 'fixture-loopback-v1'
                    FROM quantumguard.authorizations WHERE organization_id = :org AND id = :authorization_id
                """),
                    {
                        **payload,
                        "org": principal.organization_id,
                        "host": host,
                        "port": port,
                        "bundle": trust_bundle or self.fixture["trust_bundle_id"],
                    },
                )
        return payload

    def enqueue(
        self, client: TestClient, headers: dict[str, str], payload: dict[str, str]
    ) -> UUID:
        response = client.post(ROUTE, headers=headers, json=payload)
        self.assertEqual(response.status_code, 202, response.text)
        job = response.json()
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["scope"], payload)
        self.assertIsNone(job["attempt"])
        self.assertEqual(response.headers["location"], f"{ROUTE}/{job['id']}")
        return UUID(job["id"])

    def read(
        self, client: TestClient, headers: dict[str, str], job: UUID
    ) -> dict[str, object]:
        response = client.get(f"{ROUTE}/{job}", headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        data: dict[str, object] = response.json()
        return data

    def assert_terminal(
        self,
        client: TestClient,
        headers: dict[str, str],
        job: UUID,
        *,
        status: str,
        failure: str | None = None,
        evidence: TLSEvidence | None = None,
    ) -> None:
        data = self.read(client, headers, job)
        self.assertEqual(data["status"], status)
        attempt = data["attempt"]
        assert isinstance(attempt, dict)
        self.assertEqual(attempt["status"], status)
        self.assertEqual(attempt["failure_code"], failure)
        self.assertEqual(attempt["evidence"], evidence)

    def revoke(
        self, client: TestClient, headers: dict[str, str], payload: dict[str, str]
    ) -> None:
        response = client.post(
            f"/api/v1/authorizations/{payload['authorization_id']}/revoke",
            headers=headers,
        )
        self.assertEqual(response.status_code, 200, response.text)

    def no_fixture(self) -> TLSEvidence:
        self.fail("The fixture must not be read for an unauthorized or completed job.")

    def fixture_result(self) -> TLSEvidence:
        return self.fixture

    def run_job(self, job: UUID, read_fixture: Callable[[], TLSEvidence]) -> bool:
        return run_fixture_job(
            self.worker, self.alpha.organization_id, job, read_fixture
        )


class TLSScanTests(TLSScanTestCase):
    def test_results_and_execution_are_isolated_between_organizations(self) -> None:
        alpha, alpha_headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        scope = self.endpoint_grant(alpha, alpha_headers, self.alpha)
        foreign_post = beta.post(ROUTE, headers=beta_headers, json=scope)
        self.assertEqual(foreign_post.status_code, 404, foreign_post.text)
        job = self.enqueue(alpha, alpha_headers, scope)
        foreign_get = beta.get(f"{ROUTE}/{job}", headers=beta_headers)
        self.assertEqual(foreign_get.status_code, 404, foreign_get.text)
        self.assertFalse(
            run_fixture_job(
                self.worker, self.beta.organization_id, job, self.no_fixture
            )
        )
        self.assertTrue(self.run_job(job, self.fixture_result))
        self.assertFalse(self.run_job(job, self.no_fixture))
        self.assert_terminal(
            alpha, alpha_headers, job, status="completed", evidence=self.fixture
        )
        self.assertEqual(
            beta.get(f"{ROUTE}/{job}", headers=beta_headers).status_code, 404
        )
        with self.runtime.transaction() as session:
            context_value(session, "organization", self.beta.organization_id)
            for query in (
                "SELECT id FROM quantumguard.tls_jobs",
                "SELECT evidence FROM quantumguard.tls_attempts",
            ):
                self.assertEqual(session.execute(text(query)).all(), [])
        with self.assertRaises(DBAPIError), self.worker.transaction() as session:
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(
                text(
                    "UPDATE quantumguard.tls_attempts SET evidence = NULL WHERE job_id = :job"
                ),
                {"job": job},
            )

    def test_exact_binding_and_submit_role_are_required(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        scope = self.endpoint_grant(client, headers, self.alpha, bind=False)
        unbound = client.post(ROUTE, headers=headers, json=scope)
        self.assertEqual(
            (unbound.status_code, unbound.json()["code"]),
            (409, "tls_scope_unavailable"),
        )
        for invalid in (
            scope | {"endpoint_id": str(uuid4())},
            scope | {"authorization_id": str(self.alpha_grant)},
        ):
            self.assertEqual(
                client.post(ROUTE, headers=headers, json=invalid).status_code, 404
            )
        self.assertEqual(
            client.post(
                ROUTE, headers=headers, json=scope | {"host": "other.test"}
            ).status_code,
            422,
        )
        with self.owner.transaction() as session:
            session.execute(
                text(
                    "UPDATE quantumguard.memberships SET role = 'viewer' WHERE organization_id = :org AND user_id = :actor"
                ),
                {"org": self.alpha.organization_id, "actor": self.analyst.user_id},
            )
        viewer, viewer_headers = self.signed_in(ANALYST_EMAIL)
        self.assertEqual(
            viewer.post(ROUTE, headers=viewer_headers, json=scope).status_code, 403
        )
        self.assertEqual(
            viewer.get(f"{ROUTE}/{uuid4()}", headers=viewer_headers).status_code, 403
        )

    def test_revocation_before_and_during_attempt_suppresses_evidence(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        scope = self.endpoint_grant(client, headers, self.alpha)
        processing = self.enqueue(client, headers, scope)
        waiting = self.enqueue(client, headers, scope)

        def revoke_during_attempt() -> TLSEvidence:
            self.revoke(client, headers, scope)
            return self.fixture

        self.assertTrue(self.run_job(processing, revoke_during_attempt))
        self.assertTrue(self.run_job(waiting, self.no_fixture))
        for job in (processing, waiting):
            self.assert_terminal(
                client, headers, job, status="blocked", failure="authorization_inactive"
            )
        stopped = client.post(ROUTE, headers=headers, json=scope)
        self.assertEqual(
            (stopped.status_code, stopped.json()["code"]),
            (409, "authorization_inactive"),
        )

    def test_expired_grant_does_not_read_fixture(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        scope = self.endpoint_grant(client, headers, self.alpha)
        job = self.enqueue(client, headers, scope)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.authorizations
                SET granted_at = clock_timestamp() - interval '2 minutes', expires_at = clock_timestamp() - interval '1 minute'
                WHERE organization_id = :org AND id = :authorization_id
            """),
                {**scope, "org": self.alpha.organization_id},
            )
        self.assertTrue(self.run_job(job, self.no_fixture))
        self.assert_terminal(
            client, headers, job, status="blocked", failure="authorization_inactive"
        )

    def test_requester_role_and_changed_endpoint_are_revalidated(self) -> None:
        admin, admin_headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        analyst, analyst_headers = self.signed_in(ANALYST_EMAIL)
        scope = self.endpoint_grant(admin, admin_headers, self.alpha)
        analyst_job = self.enqueue(analyst, analyst_headers, scope)
        admin_job = self.enqueue(admin, admin_headers, scope)
        with self.owner.transaction() as session:
            session.execute(
                text(
                    "UPDATE quantumguard.memberships SET role = 'viewer' WHERE organization_id = :org AND user_id = :actor"
                ),
                {"org": self.alpha.organization_id, "actor": self.analyst.user_id},
            )
            session.execute(
                text(
                    "UPDATE quantumguard.endpoints SET port = 9443 WHERE organization_id = :org AND id = :endpoint_id"
                ),
                {**scope, "org": self.alpha.organization_id},
            )
        self.assertTrue(self.run_job(analyst_job, self.no_fixture))
        self.assertTrue(self.run_job(admin_job, self.no_fixture))
        self.assert_terminal(
            admin,
            admin_headers,
            analyst_job,
            status="blocked",
            failure="requester_not_permitted",
        )
        self.assert_terminal(
            admin, admin_headers, admin_job, status="blocked", failure="scope_mismatch"
        )

    def test_invalid_evidence_is_rejected_and_attempt_is_immutable(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        scope = self.endpoint_grant(client, headers, self.alpha)
        job = self.enqueue(client, headers, scope)
        self.assertTrue(
            self.run_job(job, lambda: self.fixture | {"certificate_trust": "failed"})
        )
        self.assert_terminal(
            client, headers, job, status="failed", failure="invalid_tls_evidence"
        )
        self.assertFalse(self.run_job(job, self.no_fixture))
        other = self.enqueue(client, headers, scope)
        self.assertTrue(
            self.run_job(
                other, lambda: self.fixture | {"trust_bundle_id": "sha256:" + "b" * 64}
            )
        )
        self.assert_terminal(
            client, headers, other, status="failed", failure="invalid_tls_evidence"
        )

    def test_competing_attempts_and_rollback_preserve_queue_consistency(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        scope = self.endpoint_grant(client, headers, self.alpha)
        job = self.enqueue(client, headers, scope)
        entered, release = Event(), Event()

        def fixture_waits() -> TLSEvidence:
            entered.set()
            if not release.wait(4):
                raise TimeoutError("Fixture release did not arrive.")
            raise RuntimeError("Synthetic fixture interruption.")

        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(self.run_job, job, fixture_waits)
            try:
                self.assertTrue(entered.wait(4))
                self.assertFalse(self.run_job(job, self.no_fixture))
                self.assertEqual(self.read(client, headers, job)["status"], "queued")
            finally:
                release.set()
            with self.assertRaisesRegex(RuntimeError, "fixture interruption"):
                running.result(timeout=5)
        self.assertTrue(self.run_job(job, self.fixture_result))
        self.assert_terminal(
            client, headers, job, status="completed", evidence=self.fixture
        )
