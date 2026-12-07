import json
from uuid import uuid4

from sqlalchemy import text

from app.cbom.validation import validate_cbom
from app.provision import create_user
from integration.test_scan_evidence import ScanEvidenceTestCase, algorithm_observation
from integration.test_scan_jobs import ANALYST_EMAIL


class ScanCBOMTests(ScanEvidenceTestCase):
    def test_partial_download_includes_reported_coverage_and_stable_bytes(self) -> None:
        client, headers = self.signed_in(ANALYST_EMAIL)
        first = algorithm_observation(1)
        scan = self.publish(
            self.alpha, self.alpha_grant, [first, algorithm_observation(2)], status="partial"
        )
        path = f"{scan}/cbom"
        with self.assertLogs("uvicorn.error.quantumguard.cbom", level="INFO") as records:
            response = client.get(path, headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            records.records[0].getMessage(),
            f"cbom_validated schema_version=1.7 mapping_version=1 artifact_bytes={len(response.content)} "
            f"correlation_id={response.headers['X-Correlation-ID']}",
        )
        self.assertEqual(response.headers["Content-Type"], "application/vnd.cyclonedx+json")
        self.assertEqual(response.headers["Cache-Control"], "private, no-store")
        scan_id = scan.rsplit("/", 1)[1]
        self.assertEqual(
            response.headers["Content-Disposition"], f'attachment; filename="scan-{scan_id}.cbom.json"'
        )
        self.assertEqual(client.get(path, headers=headers).content, response.content)

        document = response.json()
        validate_cbom(document)
        self.assertEqual(document["specVersion"], "1.7")
        self.assertEqual([asset["name"] for asset in document["components"]], ["sha-256"])
        details = client.get(scan, headers=headers).json()
        self.assertEqual(
            document["metadata"]["component"]["bom-ref"],
            f"urn:quantumguard:application:{details['scope']['application_id']}",
        )
        properties = {item["name"]: item["value"] for item in document["metadata"]["properties"]}
        self.assertEqual(properties["quantumguard:snapshot"], details["scope"]["snapshot"])
        self.assertEqual(properties["quantumguard:scanStatus"], "partial")
        coverage = json.loads(properties["quantumguard:coverage"])
        self.assertEqual(coverage["coverage"], details["report"]["coverage"])
        self.assertFalse(coverage["coverage"]["traversal_complete"])
        self.assertCountEqual(coverage["language_coverage"], details["report"]["language_coverage"])
        self.assertEqual(coverage["warnings"], [{"code": "deadline", "count": 1}])
        for key in ("path", "evidence_hash", "rule_id"):
            self.assertNotIn(str(first[key]).encode(), response.content)

    def test_empty_completed_report_and_unpublished_scan(self) -> None:
        client, headers = self.signed_in()
        completed = self.publish(self.alpha, self.alpha_grant, [])
        response = client.get(f"{completed}/cbom", headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        document = response.json()
        validate_cbom(document)
        self.assertEqual(document["components"], [])
        properties = {item["name"]: item["value"] for item in document["metadata"]["properties"]}
        self.assertEqual(properties["quantumguard:scanStatus"], "completed")

        queued = self.submit(self.alpha, self.alpha_grant, str(uuid4())).scan_id
        unavailable = client.get(f"/api/v1/scans/{queued}/cbom", headers=headers)
        self.assertEqual((unavailable.status_code, unavailable.json()["code"]), (409, "evidence_unavailable"))
        self.assertNotIn("Content-Disposition", unavailable.headers)

    def test_download_requires_session_role_and_matching_organization(self) -> None:
        alpha_scan = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(1)])
        beta_scan = self.publish(self.beta, self.beta_grant, [algorithm_observation(2)])
        alpha, alpha_headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        for client, headers, own, foreign in (
            (alpha, alpha_headers, alpha_scan, beta_scan), (beta, beta_headers, beta_scan, alpha_scan),
        ):
            self.assertEqual(client.get(f"{own}/cbom", headers=headers).status_code, 200)
            denied = client.get(f"{foreign}/cbom", headers=headers)
            self.assertEqual((denied.status_code, denied.json()["code"]), (404, "not_found"))
            self.assertNotIn("Content-Disposition", denied.headers)

        stale = alpha.get(f"{alpha_scan}/cbom", headers=beta_headers)
        self.assertEqual((stale.status_code, stale.json()["code"]), (409, "workspace_changed"))
        alpha.cookies.clear()
        unauthorized = alpha.get(f"{alpha_scan}/cbom", headers=alpha_headers)
        self.assertEqual((unauthorized.status_code, unauthorized.json()["code"]), (401, "session_required"))

        email = "cbom-viewer@fixture.example"
        with self.owner.transaction() as session:
            user_id = create_user(session, email, self.password)
            session.execute(
                text("""
                INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                VALUES (:org, :user_id, 'viewer')
                """),
                {"org": self.alpha.organization_id, "user_id": user_id},
            )
        viewer, viewer_headers = self.signed_in(email)
        denied = viewer.get(f"{alpha_scan}/cbom", headers=viewer_headers)
        self.assertEqual((denied.status_code, denied.json()["code"]), (403, "role_denied"))

    def test_conflicting_asset_mapping_never_returns_an_attachment(self) -> None:
        client, headers = self.signed_in()
        conflict = {**algorithm_observation(2), "algorithm_id": "sha-512"}
        scan = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(1), conflict])
        with self.assertLogs("uvicorn.error.quantumguard.cbom", level="WARNING") as records:
            response = client.get(f"{scan}/cbom", headers=headers)
        self.assertEqual((response.status_code, response.json()["code"]), (500, "internal_error"))
        self.assertEqual(
            records.records[0].getMessage(),
            "cbom_validation_failed schema_version=1.7 mapping_version=1 "
            f"correlation_id={response.headers['X-Correlation-ID']}",
        )
        self.assertEqual(response.headers["Content-Type"], "application/problem+json")
        self.assertNotIn("Content-Disposition", response.headers)
        self.assertNotIn("sha-512", response.text)
