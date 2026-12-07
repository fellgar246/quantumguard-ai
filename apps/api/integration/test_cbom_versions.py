import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from io import StringIO
from threading import Barrier
from typing import Any, cast
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.access import context_value
from app.cbom.validation import validate_cbom
from app.cbom_versions import digest
from app.database import Database
from app.evidence_retention import (
    SCAN_RETENTION_ROLE,
    purge_expired_cboms,
    purge_expired_evidence,
    set_artifact_retention,
)
from app.evidence_retention import main as purge_command
from app.provision import configure_cbom_export, configure_scan_retention
from app.settings import Settings
from integration.test_scan_evidence import ScanEvidenceTestCase, algorithm_observation
from integration.test_scan_jobs import ANALYST_EMAIL

CBOMS = "/api/v1/cboms"


class CBOMVersionTests(ScanEvidenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        settings = Settings.from_env()
        self.retention_password = str(uuid4())
        with patch.dict("os.environ", {"QG_SCAN_RETENTION_DB_PASSWORD": self.retention_password}):
            configure_scan_retention(settings)
        self.retention = Database(settings.model_copy(update={
            "db_user": SCAN_RETENTION_ROLE, "db_password": SecretStr(self.retention_password),
        }))
        self.addCleanup(self.retention.engine.dispose)

    def publish_cbom(
        self, client: TestClient, headers: dict[str, str], scan: str, expected: int = 201,
    ) -> dict[str, Any]:
        response = client.post(f"{scan}/cbom-versions", headers=headers)
        self.assertEqual(response.status_code, expected, response.text)
        self.assertEqual(response.headers["Location"], f"{CBOMS}/{response.json()['id']}")
        return cast(dict[str, Any], response.json())

    def grant(self, version: dict[str, Any], days: int | None = 2) -> None:
        configure_cbom_export(
            self.owner, self.alpha.organization_id, UUID(version["application_id"]),
            UUID(version["repository_id"]), self.alpha.user_id, days,
        )

    def expire_version(self, version: dict[str, Any]) -> None:
        with self.owner.transaction() as session:
            session.execute(text("""
                UPDATE quantumguard.cbom_versions SET published_at = now() - interval '2 days',
                    expires_at = now() - interval '1 day', marker_expires_at = now() - interval '1 second'
                WHERE id = :id
                """), {"id": UUID(version["id"])})

    def expire_source(self, scan: str) -> None:
        with self.owner.transaction() as session:
            scan_id = UUID(scan.rsplit("/", 1)[-1])
            session.execute(text("""
                UPDATE quantumguard.scan_runs SET evidence_expires_at = now() - interval '1 second'
                WHERE scan_id = :id
                """), {"id": scan_id})
            session.execute(text("""
                UPDATE quantumguard.scan_reports SET expires_at = now() - interval '1 second'
                WHERE scan_id = :id
                """), {"id": scan_id})
            session.execute(text("""
                UPDATE quantumguard.cbom_sources SET evidence_expires_at = now() - interval '1 second'
                WHERE scan_id = :id
                """), {"id": scan_id})

    def test_concurrent_equivalent_scans_deduplicate_and_replay_without_renewal(self) -> None:
        scans = [
            self.publish(self.alpha, self.alpha_grant, [algorithm_observation(line)])
            for line in (1, 2)
        ]
        clients = [self.signed_in(organization_id=self.alpha.organization_id), self.signed_in(ANALYST_EMAIL)]
        ready = Barrier(2, timeout=10)

        def publish_at(index: int) -> tuple[int, dict[str, Any]]:
            client, headers = clients[index]
            ready.wait()
            response = client.post(f"{scans[index]}/cbom-versions", headers=headers)
            return response.status_code, response.json()

        with ThreadPoolExecutor(max_workers=2) as executor:
            first, second = executor.map(publish_at, range(2))
        self.assertCountEqual([first[0], second[0]], [201, 200], (first, second))
        self.assertEqual(first[1], second[1])
        client, headers = clients[0]
        set_artifact_retention(self.owner, self.alpha.organization_id, 7)
        self.assertEqual(self.publish_cbom(client, headers, scans[0], 200), first[1])
        self.assertEqual(
            datetime.fromisoformat(first[1]["expires_at"]) - datetime.fromisoformat(first[1]["published_at"]),
            timedelta(days=30),
        )
        with self.owner.transaction() as session:
            self.assertEqual(session.scalar(text("SELECT count(*) FROM quantumguard.cbom_payloads")), 1)
            self.assertEqual(session.scalar(text("SELECT count(*) FROM quantumguard.cbom_sources")), 2)

    def test_historical_download_requires_a_live_grant_and_survives_source_purge(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        scan = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(1)])
        generated = client.get(f"{scan}/cbom", headers=headers)
        version = self.publish_cbom(client, headers, scan)
        path = f"{CBOMS}/{version['id']}/download"
        denied = client.get(path, headers=headers)
        self.assertEqual((denied.status_code, denied.json()["code"]), (403, "cbom_export_denied"))
        self.grant(version)
        self.expire_source(scan)
        self.assertEqual(purge_expired_evidence(self.retention, self.alpha.organization_id), 1)
        self.assertEqual(client.get(f"{scan}/cbom", headers=headers).status_code, 410)
        self.assertEqual(client.post(f"{scan}/cbom-versions", headers=headers).status_code, 410)
        download = client.get(path, headers=headers)
        self.assertEqual(download.status_code, 200, download.text)
        self.assertEqual(download.headers["Cache-Control"], "private, no-store")
        self.assertEqual(download.headers["Content-Type"], "application/vnd.cyclonedx+json")
        self.assertEqual(download.content, generated.content)
        self.assertEqual(digest(download.content), version["artifact_sha256"])
        validate_cbom(download.json())
        with self.owner.transaction() as session:
            session.execute(text("""
                UPDATE quantumguard.cbom_payloads SET artifact = :artifact WHERE version_id = :id
                """), {"artifact": b"{}", "id": UUID(version["id"])})
        invalid = client.get(path, headers=headers)
        self.assertEqual((invalid.status_code, invalid.json()["code"]), (500, "internal_error"))
        self.assertNotIn("Content-Disposition", invalid.headers)
        self.grant(version, None)
        self.assertEqual(client.get(path, headers=headers).status_code, 403)

    def test_history_diff_and_rls_are_scoped_to_the_active_organization(self) -> None:
        alpha, alpha_headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        scan = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(1)])
        original = self.publish_cbom(alpha, alpha_headers, scan)
        updated = self.publish_cbom(alpha, alpha_headers, self.publish(
            self.alpha, self.alpha_grant, [], status="partial",
        ))
        outsider = self.publish_cbom(beta, beta_headers, self.publish(
            self.beta, self.beta_grant, [algorithm_observation(1)],
        ))
        self.assertNotEqual(original["id"], outsider["id"])
        self.assertEqual(original["semantic_digest"], outsider["semantic_digest"])
        query = {"application_id": original["application_id"], "limit": 1}
        first = alpha.get(CBOMS, headers=alpha_headers, params=query)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual([row["id"] for row in first.json()["items"]], [updated["id"]])
        cursor = first.json()["next_cursor"]
        second = alpha.get(CBOMS, headers=alpha_headers, params={**query, "cursor": cursor})
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual([row["id"] for row in second.json()["items"]], [original["id"]])
        self.assertIsNone(second.json()["next_cursor"])
        invalid_cursor = alpha.get(CBOMS, headers=alpha_headers, params={
            **query, "cursor": cursor, "repository_id": original["repository_id"],
        })
        self.assertEqual((invalid_cursor.status_code, invalid_cursor.json()["code"]), (422, "invalid_cursor"))
        self.assertEqual(beta.get(CBOMS, headers=beta_headers, params=query).status_code, 404)
        self.assertEqual(beta.post(f"{scan}/cbom-versions", headers=beta_headers).status_code, 404)
        for path in (f"{CBOMS}/{original['id']}", f"{CBOMS}/{original['id']}/download"):
            self.assertEqual(beta.get(path, headers=beta_headers).status_code, 404)

        pair = {"from_id": original["id"], "to_id": updated["id"]}
        result = alpha.get(f"{CBOMS}/diff", headers=alpha_headers, params=pair)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["coverage"]["assessment"], "regressed")
        self.assertEqual([asset["change"] for asset in result.json()["changes"]], ["not_observed"])
        self.assertEqual(alpha.get(f"{CBOMS}/diff", headers=alpha_headers, params={
            **pair, "to_id": outsider["id"],
        }).status_code, 404)
        with self.runtime.transaction() as session:
            for table in ("cbom_versions", "cbom_payloads", "cbom_sources"):
                self.assertEqual(session.scalar(text(f"SELECT count(*) FROM quantumguard.{table}")), 0)
            context_value(session, "organization", self.beta.organization_id)
            self.assertEqual(session.scalars(text("SELECT id FROM quantumguard.cbom_versions")).all(), [UUID(outsider["id"])])
            self.assertEqual(session.scalar(text("SELECT count(*) FROM quantumguard.cbom_payloads")), 1)
        with self.assertRaises(DBAPIError) as immutable, self.runtime.transaction() as session:
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(text("UPDATE quantumguard.cbom_versions SET expires_at = now()"))
        self.assertEqual(getattr(immutable.exception.orig, "sqlstate", None), "42501")

    def test_policy_changes_and_expiry_preserve_markers_without_foreign_purge(self) -> None:
        alpha, alpha_headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        alpha_scan = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(1)])
        original = self.publish_cbom(alpha, alpha_headers, alpha_scan)
        set_artifact_retention(self.owner, self.alpha.organization_id, 7)
        active = self.publish_cbom(alpha, alpha_headers, self.publish(self.alpha, self.alpha_grant, []))
        self.assertEqual(
            datetime.fromisoformat(active["expires_at"]) - datetime.fromisoformat(active["published_at"]),
            timedelta(days=7),
        )
        set_artifact_retention(self.owner, self.alpha.organization_id, 0)
        refused = self.publish(self.alpha, self.alpha_grant, [], status="partial")
        disabled = alpha.post(f"{refused}/cbom-versions", headers=alpha_headers)
        self.assertEqual((disabled.status_code, disabled.json()["code"]), (409, "artifact_retention_disabled"))
        self.assertEqual(self.publish_cbom(alpha, alpha_headers, alpha_scan, 200), original)
        foreign = self.publish_cbom(beta, beta_headers, self.publish(self.beta, self.beta_grant, []))

        self.expire_version(original)
        self.expire_version(foreign)
        self.grant(original)
        version_path = f"{CBOMS}/{original['id']}"
        for suffix in ("", "/download"):
            self.assertEqual(alpha.get(version_path + suffix, headers=alpha_headers).status_code, 410)
            self.assertEqual(beta.get(version_path + suffix, headers=beta_headers).status_code, 404)
        expired_diff = alpha.get(f"{CBOMS}/diff", headers=alpha_headers, params={
            "from_id": original["id"], "to_id": active["id"],
        })
        self.assertEqual(expired_diff.status_code, 410)
        with (
            patch.dict("os.environ", {"QG_DB_USER": SCAN_RETENTION_ROLE, "QG_DB_PASSWORD": self.retention_password}),
            patch("sys.argv", ["scan-retention", str(self.alpha.organization_id), "--cbom"]),
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(purge_command(), 0)
            self.assertIn("Purged 1 CBOM payloads and 0 version markers", output.getvalue())
        self.assertEqual(purge_expired_cboms(self.retention, self.alpha.organization_id), (0, 0))
        with self.owner.transaction() as session:
            self.assertCountEqual(session.scalars(text("SELECT version_id FROM quantumguard.cbom_payloads")).all(),
                                  [UUID(active["id"]), UUID(foreign["id"])])
        self.assertEqual(alpha.get(version_path, headers=alpha_headers).status_code, 410)
        self.assertEqual(alpha.get(f"{CBOMS}/{active['id']}", headers=alpha_headers).status_code, 200)
        replay = alpha.post(f"{alpha_scan}/cbom-versions", headers=alpha_headers)
        self.assertEqual((replay.status_code, replay.json()["code"]), (410, "cbom_expired"))
        self.expire_source(alpha_scan)
        self.assertEqual(purge_expired_cboms(self.retention, self.alpha.organization_id), (0, 1))
        self.assertEqual(alpha.get(version_path, headers=alpha_headers).status_code, 404)
        self.assertEqual(alpha.get(alpha_scan, headers=alpha_headers).json()["status"], "completed")

    def test_distinct_snapshots_with_equal_counters_do_not_imply_removals(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        first = algorithm_observation(1)
        second = {**algorithm_observation(2), "algorithm_id": "sha-512", "asset_id": "sha256:" + "b" * 64}
        original = self.publish_cbom(client, headers, self.publish(self.alpha, self.alpha_grant, [first, second]))
        next_grant = uuid4()
        next_snapshot = "sha256:" + "9" * 64
        with self.owner.transaction() as session:
            session.execute(text("""
                INSERT INTO quantumguard.authorizations
                    (organization_id, application_id, id, repository_id, snapshot, granted_by, granted_at, expires_at)
                SELECT organization_id, application_id, :new_id, repository_id, :snapshot, granted_by, granted_at, expires_at
                FROM quantumguard.authorizations WHERE organization_id = :org AND id = :source
                """), {"org": self.alpha.organization_id, "source": self.alpha_grant,
                        "new_id": next_grant, "snapshot": next_snapshot})
        unchanged = self.publish_cbom(client, headers, self.publish(self.alpha, next_grant, [second, first]))
        self.assertNotEqual(original["id"], unchanged["id"])
        self.assertEqual(original["semantic_digest"], unchanged["semantic_digest"])
        self.assertEqual(original["coverage_digest"], unchanged["coverage_digest"])
        self.assertEqual(unchanged["provenance"]["snapshot"], next_snapshot)
        # The fixture owner changes serialization to exercise the comparison reader.
        target_id = UUID(unchanged["id"])
        with self.owner.transaction() as session:
            document = json.loads(session.execute(text("""
                SELECT artifact FROM quantumguard.cbom_payloads WHERE version_id = :id
                """), {"id": target_id}).scalar_one())
            document["components"].reverse()
            document["metadata"]["timestamp"] = "2025-01-01T00:00:00Z"
            validate_cbom(document)
            self.replace_fixture_artifact(session, target_id, document)
        pair = {"from_id": original["id"], "to_id": unchanged["id"]}
        with self.assertLogs("uvicorn.error.quantumguard.cbom", level="INFO") as logs:
            same = client.get(f"{CBOMS}/diff", headers=headers, params=pair)
        self.assertEqual(same.status_code, 200, same.text)
        self.assertEqual(same.json()["changes"], [])
        self.assertRegex(logs.output[0], r"outcome=success coverage=unknown change_count=0 duration_ms=\d+\.\d+")
        document["components"][0]["description"] = "Synthetic component description"
        validate_cbom(document)
        with self.owner.transaction() as session:
            self.replace_fixture_artifact(session, target_id, document)
        modified = client.get(f"{CBOMS}/diff", headers=headers, params=pair)
        self.assertEqual(modified.status_code, 200, modified.text)
        self.assertEqual([asset["change"] for asset in modified.json()["changes"]], ["modified"])
        absent = self.publish_cbom(client, headers, self.publish(self.alpha, next_grant, []))
        result = client.get(f"{CBOMS}/diff", headers=headers, params={
            "from_id": original["id"], "to_id": absent["id"],
        })
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["coverage"]["assessment"], "unknown")
        self.assertEqual([asset["change"] for asset in result.json()["changes"]], ["not_observed", "not_observed"])
        inverse = client.get(f"{CBOMS}/diff", headers=headers, params={
            "from_id": absent["id"], "to_id": original["id"],
        })
        self.assertEqual(inverse.status_code, 200, inverse.text)
        self.assertEqual([asset["change"] for asset in inverse.json()["changes"]], ["added", "added"])

    @staticmethod
    def replace_fixture_artifact(session: Session, version_id: UUID, document: dict[str, Any]) -> None:
        artifact = json.dumps(document).encode()
        session.execute(text("""
            UPDATE quantumguard.cbom_payloads SET artifact = :artifact, artifact_sha256 = :digest
            WHERE version_id = :id
            """), {"artifact": artifact, "digest": digest(artifact), "id": version_id})

    def test_diff_separates_coverage_only_changes_and_rejects_incompatible_profiles(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        baseline = self.publish_cbom(client, headers, self.publish(
            self.alpha, self.alpha_grant, [algorithm_observation(1)],
        ))
        partial = self.publish_cbom(client, headers, self.publish(
            self.alpha, self.alpha_grant, [algorithm_observation(2)], status="partial",
        ))
        self.assertEqual(baseline["semantic_digest"], partial["semantic_digest"])
        self.assertNotEqual(baseline["coverage_digest"], partial["coverage_digest"])
        self.assertNotEqual(baseline["id"], partial["id"])
        result = client.get(f"{CBOMS}/diff", headers=headers, params={
            "from_id": baseline["id"], "to_id": partial["id"],
        })
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["changes"], [])
        self.assertEqual(result.json()["coverage"]["assessment"], "regressed")

        for version, code in (
            (self.publish_cbom(client, headers, self.publish(
                self.alpha, self.alpha_grant, [], registry_digest="sha256:" + "7" * 64,
            )), "cbom_incompatible"),
            (self.publish_cbom(client, headers, self.publish(self.alpha, self.other_grant, [])), "cbom_scope_mismatch"),
        ):
            response = client.get(f"{CBOMS}/diff", headers=headers, params={
                "from_id": baseline["id"], "to_id": version["id"],
            })
            self.assertEqual((response.status_code, response.json()["code"]), (409, code))
