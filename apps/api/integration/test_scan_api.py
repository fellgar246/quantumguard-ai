from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.main import create_app
from app.provision import create_user
from integration.test_scan_jobs import ANALYST_EMAIL, ScanPersistenceTestCase


class ScanApiTests(ScanPersistenceTestCase):
    def test_submit_replay_and_read_are_scoped_to_the_active_organization(self) -> None:
        alpha, headers = self.signed_in()
        submit_headers = {**headers, "Idempotency-Key": "first-scan"}
        payload = {"authorization_id": str(self.alpha_grant)}
        response = alpha.post("/api/v1/scans", headers=submit_headers, json=payload)
        self.assertEqual(response.status_code, 202, response.text)
        scan = response.json()
        location = f"/api/v1/scans/{scan['id']}"
        self.assertEqual(response.headers["Location"], location)
        self.assertEqual(response.headers["Cache-Control"], "private, no-store")
        self.assertEqual(response.headers["X-Correlation-ID"], scan["correlation_id"])
        self.assertEqual(scan["requested_by"], str(self.alpha.user_id))
        self.assertEqual(scan["scope"]["authorization_id"], str(self.alpha_grant))
        self.assertEqual(scan["status"], "queued")
        self.assertTrue(scan["queued_at"].endswith("Z"))
        self.assertEqual(
            (scan["attempts"], scan["report"], scan["evidence_status"]),
            ([], None, "unavailable"),
        )
        self.assertEqual(alpha.get(location, headers=headers).json(), scan)

        replay = alpha.post("/api/v1/scans", headers=submit_headers, json=payload)
        self.assertEqual(replay.status_code, 202, replay.text)
        self.assertEqual(replay.headers["Location"], location)
        self.assertEqual(replay.json(), scan)
        conflict = alpha.post(
            "/api/v1/scans",
            headers=submit_headers,
            json={"authorization_id": str(self.other_grant)},
        )
        self.assertEqual(
            (conflict.status_code, conflict.json()["code"]),
            (409, "idempotency_conflict"),
        )
        analyst, analyst_headers = self.signed_in(ANALYST_EMAIL)
        self.assertEqual(analyst.get(location, headers=analyst_headers).json(), scan)
        other_actor = analyst.post(
            "/api/v1/scans",
            headers={**analyst_headers, "Idempotency-Key": "first-scan"},
            json=payload,
        )
        self.assertEqual(
            (other_actor.status_code, other_actor.json()["code"]),
            (409, "idempotency_conflict"),
        )

        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        foreign = beta.get(location, headers=beta_headers)
        missing = beta.get(f"/api/v1/scans/{uuid4()}", headers=beta_headers)
        self.assertEqual((foreign.status_code, missing.status_code), (404, 404))
        for field in ("status", "code", "title", "detail", "type"):
            self.assertEqual(foreign.json()[field], missing.json()[field])
        self.assertNotIn(scan["id"], foreign.text)
        self.assertEqual(foreign.headers["Cache-Control"], "private, no-store")
        beta_created = beta.post(
            "/api/v1/scans",
            headers={**beta_headers, "Idempotency-Key": "first-scan"},
            json={"authorization_id": str(self.beta_grant)},
        )
        self.assertEqual(beta_created.status_code, 202, beta_created.text)
        self.assertNotEqual(beta_created.json()["id"], scan["id"])
        foreign_grant = alpha.post(
            "/api/v1/scans",
            headers={**headers, "Idempotency-Key": "foreign-grant"},
            json={"authorization_id": str(self.beta_grant)},
        )
        self.assertEqual(
            (foreign_grant.status_code, foreign_grant.json()["code"]),
            (404, "not_found"),
        )

        with self.owner.transaction() as session:
            params = {"org": self.alpha.organization_id, "scan_id": UUID(scan["id"])}
            self.assertEqual(
                session.scalar(
                    text("""
                SELECT count(*) FROM quantumguard.scan_jobs WHERE organization_id = :org
            """),
                    params,
                ),
                1,
            )
            self.assertEqual(
                session.scalar(
                    text("""
                SELECT count(*) FROM quantumguard.scan_outbox
                WHERE organization_id = :org AND aggregate_id = :scan_id AND event_type = 'scan.requested'
            """),
                    params,
                ),
                1,
            )
            self.assertEqual(
                session.scalar(
                    text("""
                SELECT count(*) FROM quantumguard.audit_events
                WHERE organization_id = :org AND resource_id = :scan_id AND event_type = 'scan.requested'
            """),
                    params,
                ),
                1,
            )

    def test_protection_and_validation_reject_requests_without_creating_work(
        self,
    ) -> None:
        alpha, headers = self.signed_in()
        payload = {"authorization_id": str(self.alpha_grant)}
        headers = {**headers, "Idempotency-Key": "protected-scan"}
        viewer_email = "viewer@fixture.example"
        with self.owner.transaction() as session:
            viewer_id = create_user(session, viewer_email, self.password)
            session.execute(
                text("""
                INSERT INTO quantumguard.memberships (organization_id, user_id, role) VALUES (:org, :id, 'viewer')
            """),
                {"org": self.alpha.organization_id, "id": viewer_id},
            )
        viewer, viewer_headers = self.signed_in(viewer_email)
        refused = viewer.post(
            "/api/v1/scans",
            headers={**viewer_headers, "Idempotency-Key": "viewer-key"},
            json=payload,
        )
        self.assertEqual(
            (refused.status_code, refused.json()["code"]), (403, "role_denied")
        )
        refused = viewer.get(f"/api/v1/scans/{uuid4()}", headers=viewer_headers)
        self.assertEqual(
            (refused.status_code, refused.json()["code"]), (403, "role_denied")
        )
        refused = viewer.get("/api/v1/scans", headers=viewer_headers)
        self.assertEqual(
            (refused.status_code, refused.json()["code"]), (403, "role_denied")
        )
        wrong_workspace = alpha.get(
            "/api/v1/scans",
            headers={**headers, "x-qg-workspace": str(self.beta.organization_id)},
        )
        self.assertEqual(
            (wrong_workspace.status_code, wrong_workspace.json()["code"]),
            (409, "workspace_changed"),
        )

        for changed, status, code in (
            ({"origin": "https://outside.example"}, 403, "origin_denied"),
            ({"x-qg-csrf": "invalid"}, 403, "csrf_denied"),
            (
                {"x-qg-workspace": str(self.beta.organization_id)},
                409,
                "workspace_changed",
            ),
            ({"Idempotency-Key": "bad key"}, 422, "validation_error"),
        ):
            with self.subTest(code=code):
                denied = alpha.post(
                    "/api/v1/scans", headers={**headers, **changed}, json=payload
                )
                self.assertEqual(
                    (denied.status_code, denied.json()["code"]), (status, code)
                )
        missing_key = {
            name: value for name, value in headers.items() if name != "Idempotency-Key"
        }
        self.assertEqual(
            alpha.post("/api/v1/scans", headers=missing_key, json=payload).status_code,
            422,
        )
        extra_body = alpha.post(
            "/api/v1/scans",
            headers=headers,
            json={**payload, "snapshot": "untrusted-input"},
        )
        self.assertEqual(extra_body.status_code, 422)
        self.assertNotIn("untrusted-input", extra_body.text)
        with TestClient(create_app(self.runtime_settings)) as anonymous:
            self.assertEqual(
                anonymous.post(
                    "/api/v1/scans", headers=headers, json=payload
                ).status_code,
                401,
            )
            self.assertEqual(
                anonymous.get(f"/api/v1/scans/{uuid4()}", headers=headers).status_code,
                401,
            )
        with self.owner.transaction() as session:
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_jobs")), 0
            )

    def test_scan_database_outage_has_a_redacted_problem_response(self) -> None:
        client, headers = self.signed_in()
        exc = OperationalError(
            "SELECT secret_value", None, RuntimeError("private-connection-detail")
        )
        with patch("app.access.Database.transaction", side_effect=exc):
            response = client.get(f"/api/v1/scans/{uuid4()}", headers=headers)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["code"], "scan_service_unavailable")
        self.assertNotIn("private-connection-detail", response.text)
