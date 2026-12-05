from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import text

from integration.test_scan_jobs import ANALYST_EMAIL, ScanPersistenceTestCase

HISTORY = "/api/v1/scans"


class ScanHistoryTests(ScanPersistenceTestCase):
    def test_pages_keep_timestamp_and_uuid_order_with_new_submissions(self) -> None:
        client, headers = self.signed_in(ANALYST_EMAIL)
        # Use equal microsecond timestamps to exercise the UUID tie-break at a page boundary.
        scans = sorted(
            self.submit(self.alpha, self.alpha_grant, f"ordered-{number}").scan_id
            for number in range(4)
        )
        recent = datetime(2025, 1, 1, microsecond=123456, tzinfo=UTC)
        earlier = recent - timedelta(microseconds=1)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_jobs SET queued_at = :time
                WHERE organization_id = :org AND id = :scan_id
                """),
                [
                    {
                        "org": self.alpha.organization_id,
                        "scan_id": scan_id,
                        "time": earlier if scan_id == scans[-1] else recent,
                    }
                    for scan_id in scans
                ],
            )
        expected = [str(scan_id) for scan_id in [*reversed(scans[:-1]), scans[-1]]]
        response = client.get(HISTORY, headers=headers, params={"limit": 2})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["Cache-Control"], "private, no-store")
        first = response.json()
        self.assertEqual([item["id"] for item in first["items"]], expected[:2])
        self.assertEqual(first["items"][1]["queued_at"], "2025-01-01T00:00:00.123456Z")
        self.assertEqual(first["items"][1]["evidence_status"], "unavailable")
        for item in first["items"]:
            self.assertNotIn("attempts", item)
            self.assertNotIn("report", item)

        new = self.submit(self.alpha, self.alpha_grant, "new-during-pagination").scan_id
        cursor = first["next_cursor"]
        for index in (2, 3):
            self.assertIsNotNone(cursor)
            response = client.get(
                HISTORY, headers=headers, params={"limit": 1, "cursor": cursor}
            )
            self.assertEqual(response.status_code, 200, response.text)
            page = response.json()
            self.assertEqual([item["id"] for item in page["items"]], [expected[index]])
            cursor = page["next_cursor"]
        self.assertIsNone(cursor)
        fresh = client.get(HISTORY, headers=headers)
        self.assertEqual(
            [item["id"] for item in fresh.json()["items"]], [str(new), *expected]
        )

    def test_filters_and_cursors_are_bound_to_the_active_organization(self) -> None:
        alpha, headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        first = self.submit(self.alpha, self.alpha_grant, "alpha-first").scan_id
        second = self.submit(self.alpha, self.alpha_grant, "alpha-second").scan_id
        running = self.submit(self.alpha, self.alpha_grant, "alpha-running").scan_id
        other = self.submit(self.alpha, self.other_grant, "alpha-other").scan_id
        foreign = self.submit(self.beta, self.beta_grant, "beta-first").scan_id
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_jobs SET status = 'running', started_at = now()
                WHERE organization_id = :org AND id = :scan_id
                """),
                {"org": self.alpha.organization_id, "scan_id": running},
            )
        own = alpha.get(HISTORY, headers=headers).json()["items"]
        apps = {item["id"]: item["scope"]["application_id"] for item in own}
        self.assertEqual(set(apps), {str(first), str(second), str(running), str(other)})
        beta_result = beta.get(HISTORY, headers=beta_headers).json()["items"]
        self.assertEqual([item["id"] for item in beta_result], [str(foreign)])

        application_id = apps[str(first)]
        filters = {"application_id": application_id, "status": "queued", "limit": 1}
        response = alpha.get(HISTORY, headers=headers, params=filters)
        self.assertEqual(response.status_code, 200, response.text)
        page = response.json()
        self.assertEqual([item["id"] for item in page["items"]], [str(second)])
        cursor = page["next_cursor"]
        self.assertIsNotNone(cursor)
        next_page = alpha.get(
            HISTORY,
            headers=headers,
            params={
                **filters,
                "application_id": application_id.upper(),
                "cursor": cursor,
            },
        )
        self.assertEqual(next_page.status_code, 200, next_page.text)
        self.assertEqual(
            [item["id"] for item in next_page.json()["items"]], [str(first)]
        )
        self.assertIsNone(next_page.json()["next_cursor"])

        running_only = alpha.get(HISTORY, headers=headers, params={"status": "running"})
        self.assertEqual(
            [item["id"] for item in running_only.json()["items"]], [str(running)]
        )
        application_only = alpha.get(
            HISTORY, headers=headers, params={"application_id": application_id}
        )
        self.assertEqual(
            [item["id"] for item in application_only.json()["items"]],
            [str(running), str(second), str(first)],
        )
        none = alpha.get(
            HISTORY, headers=headers, params={**filters, "status": "failed"}
        )
        self.assertEqual(none.json(), {"items": [], "next_cursor": None})

        tampered = ("A" if cursor[0] != "A" else "B") + cursor[1:]
        for client, scope, query in (
            (alpha, headers, {**filters, "cursor": cursor, "status": "running"}),
            (
                alpha,
                headers,
                {**filters, "cursor": cursor, "application_id": apps[str(other)]},
            ),
            (alpha, headers, {**filters, "cursor": tampered}),
            (beta, beta_headers, {**filters, "cursor": cursor}),
        ):
            denied = client.get(HISTORY, headers=scope, params=query)
            self.assertEqual(
                (denied.status_code, denied.json()["code"]), (422, "invalid_cursor")
            )
        registry_page = alpha.get(
            "/api/v1/applications", headers=headers, params={"limit": 1}
        )
        wrong_route = alpha.get(
            HISTORY,
            headers=headers,
            params={"cursor": registry_page.json()["next_cursor"]},
        )
        self.assertEqual(
            (wrong_route.status_code, wrong_route.json()["code"]),
            (422, "invalid_cursor"),
        )
        for app_id in (beta_result[0]["scope"]["application_id"], str(uuid4())):
            missing = alpha.get(
                HISTORY, headers=headers, params={"application_id": app_id}
            )
            self.assertEqual(
                (missing.status_code, missing.json()["code"]), (404, "not_found")
            )

    def test_default_page_size_and_query_validation(self) -> None:
        alpha, headers = self.signed_in()
        for number in range(26):
            self.submit(self.alpha, self.alpha_grant, f"default-{number}")
        response = alpha.get(HISTORY, headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(len(response.json()["items"]), 25)
        self.assertIsNotNone(response.json()["next_cursor"])
        maximum = alpha.get(HISTORY, headers=headers, params={"limit": 100})
        self.assertEqual(len(maximum.json()["items"]), 26)
        self.assertIsNone(maximum.json()["next_cursor"])
        for query in (
            {"limit": "0"},
            {"limit": "101"},
            {"status": "invalid-status"},
            {"application_id": "invalid-uuid"},
            {"cursor": "!" * 2049},
        ):
            with self.subTest(query=query):
                invalid = alpha.get(HISTORY, headers=headers, params=query)
                self.assertEqual(
                    (invalid.status_code, invalid.json()["code"]),
                    (422, "validation_error"),
                )
