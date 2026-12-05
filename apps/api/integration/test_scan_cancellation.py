from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.access import context_value
from app.provision import create_user
from integration.test_scan_jobs import ANALYST_EMAIL, ScanPersistenceTestCase


class ScanCancellationTests(ScanPersistenceTestCase):
    def test_queued_cancellation_is_atomic_and_idempotent_across_actors(self) -> None:
        scan_id = self.submit(self.analyst, self.alpha_grant, "cancel-twice").scan_id
        path = f"/api/v1/scans/{scan_id}"
        admin, admin_headers = self.signed_in()
        analyst, analyst_headers = self.signed_in(ANALYST_EMAIL)
        ready = Barrier(2)

        def cancel(client: TestClient, headers: dict[str, str]) -> dict[str, object]:
            ready.wait(timeout=5)
            response = client.post(f"{path}/cancel", headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            body: dict[str, object] = response.json()
            return body

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(cancel, admin, admin_headers)
            second = executor.submit(cancel, analyst, analyst_headers)
            cancelled = first.result(timeout=10)
            self.assertEqual(second.result(timeout=10), cancelled)

        self.assertEqual(cancelled["status"], "cancelled")
        self.assertEqual(cancelled["attempts"], [])
        self.assertIsNone(cancelled["started_at"])
        self.assertIsNone(cancelled["report"])
        self.assertEqual(cancelled["finished_at"], cancelled["cancel_requested_at"])
        self.assertEqual(admin.get(path, headers=admin_headers).json(), cancelled)
        self.assertEqual(
            admin.get(
                "/api/v1/scans", headers=admin_headers, params={"status": "cancelled"}
            ).json()["items"][0]["id"],
            str(scan_id),
        )

        params = {"org": self.alpha.organization_id, "scan_id": scan_id}
        with self.owner.transaction() as session:
            result = session.execute(
                text("""
                SELECT job.cancel_requested_by, job.correlation_id, run.attempt_number,
                    run.finished_at, run.status AS run_status, event.occurred_at, event.status AS event_status,
                    event.correlation_id AS event_correlation
                FROM quantumguard.scan_jobs AS job
                JOIN quantumguard.scan_runs AS run
                    ON (run.organization_id, run.scan_id) = (job.organization_id, job.id)
                JOIN quantumguard.scan_outbox AS event
                    ON (event.organization_id, event.aggregate_id) = (job.organization_id, job.id)
                    AND event.event_type = 'scan.completed'
                WHERE job.organization_id = :org AND job.id = :scan_id
                """),
                params,
            ).one()
            self.assertIsNone(result.attempt_number)
            self.assertEqual(
                (result.run_status, result.event_status), ("cancelled", "cancelled")
            )
            self.assertEqual(result.occurred_at, result.finished_at)
            self.assertEqual(result.event_correlation, result.correlation_id)
            (actor,) = session.execute(
                text("""
                SELECT actor_id FROM quantumguard.audit_events
                WHERE organization_id = :org AND resource_id = :scan_id
                    AND event_type = 'scan.cancel_requested'
                """),
                params,
            ).one()
            self.assertIn(actor, (self.alpha.user_id, self.analyst.user_id))
            self.assertEqual(actor, result.cancel_requested_by)

    def test_cancellation_permissions_and_organization_isolation(self) -> None:
        alpha, headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        analyst, analyst_headers = self.signed_in(ANALYST_EMAIL)
        owned = self.submit(self.alpha, self.alpha_grant, "admin-submission").scan_id
        analyst_scan = self.submit(
            self.analyst, self.alpha_grant, "analyst-submission"
        ).scan_id
        other_scan = self.submit(
            self.analyst, self.alpha_grant, "analyst-second"
        ).scan_id
        foreign = self.submit(self.beta, self.beta_grant, "foreign-submission").scan_id
        path = f"/api/v1/scans/{owned}/cancel"

        denied = analyst.post(path, headers=analyst_headers)
        self.assertEqual(
            (denied.status_code, denied.json()["code"]), (403, "role_denied")
        )
        accepted = analyst.post(
            f"/api/v1/scans/{analyst_scan}/cancel", headers=analyst_headers
        )
        self.assertEqual(
            (accepted.status_code, accepted.json()["status"]), (200, "cancelled")
        )
        accepted = alpha.post(f"/api/v1/scans/{other_scan}/cancel", headers=headers)
        self.assertEqual(
            (accepted.status_code, accepted.json()["status"]), (200, "cancelled")
        )

        with self.owner.transaction() as session:
            email = "cancel-viewer@fixture.example"
            user = create_user(session, email, self.password)
            session.execute(
                text("""
                INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                VALUES (:org, :actor, 'viewer')
                """),
                {"org": self.alpha.organization_id, "actor": user},
            )
        viewer, viewer_headers = self.signed_in(email)
        denied = viewer.post(path, headers=viewer_headers)
        self.assertEqual(
            (denied.status_code, denied.json()["code"]), (403, "role_denied")
        )
        for updated, expected in (
            ({"origin": "https://outside.example"}, (403, "origin_denied")),
            ({"x-qg-csrf": "invalid"}, (403, "csrf_denied")),
            (
                {"x-qg-workspace": str(self.beta.organization_id)},
                (409, "workspace_changed"),
            ),
        ):
            denied = alpha.post(path, headers={**headers, **updated})
            self.assertEqual((denied.status_code, denied.json()["code"]), expected)

        foreign_path = f"/api/v1/scans/{foreign}"
        outside = alpha.post(f"{foreign_path}/cancel", headers=headers)
        missing = alpha.post(f"/api/v1/scans/{uuid4()}/cancel", headers=headers)
        self.assertEqual((outside.status_code, missing.status_code), (404, 404))
        for field in ("status", "code", "title", "detail", "type"):
            self.assertEqual(outside.json()[field], missing.json()[field])
        self.assertNotIn(str(foreign), outside.text)
        self.assertEqual(
            beta.get(foreign_path, headers=beta_headers).json()["status"], "queued"
        )
        self.assertEqual(
            alpha.get(path.removesuffix("/cancel"), headers=headers).json()["status"],
            "queued",
        )
        self.assertEqual(
            beta.post(f"{foreign_path}/cancel", headers=beta_headers).json()["status"],
            "cancelled",
        )

    def test_api_database_role_cannot_write_job_directly(self) -> None:
        scan_id = self.submit(self.alpha, self.alpha_grant, "restricted-write").scan_id
        with (
            self.assertRaises(DBAPIError) as denied,
            self.runtime.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            context_value(session, "user", self.alpha.user_id)
            session.execute(
                text("""
                UPDATE quantumguard.scan_jobs
                SET cancel_requested_by = :actor, cancel_requested_at = clock_timestamp()
                WHERE organization_id = :org AND id = :scan_id
                """),
                {
                    "org": self.alpha.organization_id,
                    "actor": self.alpha.user_id,
                    "scan_id": scan_id,
                },
            )
        self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "42501")
