"""Rescan a rendered lab patch with the isolated scanner and compare real CBOMs."""

import os
from pathlib import Path
from unittest import skipUnless

from sqlalchemy import text

from app.scan_dispatch import ScanDispatcher
from app.scan_runner import DockerScanRunner
from app.scan_worker import ScanWorker, SnapshotScope
from integration.test_remediations import RemediationTestCase


@skipUnless(
    os.environ.get("QG_TEST_LAB_BASE_IMAGE")
    and os.environ.get("QG_TEST_LAB_PATCHED_IMAGE"),
    "Run make remediation-dispatch-verify to rescan the rendered lab patch.",
)
class RemediationDispatchTests(RemediationTestCase):
    def test_scanner_reassessment_shows_the_legacy_digest_removed(self) -> None:
        approval, scope, _ = self.lab_plan(Path("/labs"))
        status, remediation = self.remediate(self.requester, approval)
        self.assertEqual(status, 201, remediation)
        result = remediation["patch"]["result_snapshot"]
        self.base_scan(scope)
        org = self.alpha.organization_id
        app, repo = scope["application_id"], scope["repository_id"]
        dispatcher = ScanDispatcher(
            ScanWorker(self.worker_database, org),
            DockerScanRunner(Path("/run/quantumguard-docker.sock")),
            {
                SnapshotScope(org, app, repo, scope["snapshot"]): os.environ[
                    "QG_TEST_LAB_BASE_IMAGE"
                ],
                SnapshotScope(org, app, repo, result): os.environ[
                    "QG_TEST_LAB_PATCHED_IMAGE"
                ],
            },
        )
        for _ in range(2):
            self.assertIsNotNone(dispatcher.run_next())
        with self.owner.transaction() as session:
            outcomes: dict[str, str] = dict(
                session.execute(
                    text("""
                    SELECT snapshot, status FROM quantumguard.scan_jobs
                    WHERE application_id = :app
                """),
                    {"app": app},
                ).all()
            )
        self.assertEqual(
            outcomes, {scope["snapshot"]: "completed", result: "completed"}
        )

        client, headers = self.reviewer
        path = f"/api/v1/remediations/{remediation['id']}"
        response = client.post(path + "/reassessment", headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        reassessment = response.json()["reassessment"]
        diff = client.get(
            "/api/v1/cboms/diff",
            headers=headers,
            params={
                "from_id": reassessment["from_version_id"],
                "to_id": reassessment["to_version_id"],
            },
        ).json()
        removed = [
            change["before"]["name"]
            for change in diff["changes"]
            if change["change"] == "not_observed"
        ]
        self.assertEqual(removed, ["md5"], diff["changes"])
        self.assertGreaterEqual(reassessment["not_observed"], 1)
        self.assertEqual(reassessment["added"], 0, diff["changes"])
