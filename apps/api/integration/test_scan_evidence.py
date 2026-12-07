import json
from typing import Literal
from unittest.mock import patch
from uuid import UUID, uuid4

from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.access import Principal, context_value
from app.database import Database
from app.provision import configure_scan_worker
from app.scan_worker import ScanWorker
from app.scanner_contract import FORMAT_NAMES, ScannerReportV13
from app.settings import Settings
from integration.test_scan_jobs import ANALYST_EMAIL, ScanPersistenceTestCase

ALGORITHM_ASSET = "sha256:" + "a" * 64
CERTIFICATE_ASSET = "sha256:" + "b" * 64


def algorithm_observation(line: int, source: str = "a") -> dict[str, object]:
    return {
        "asset_type": "algorithm",
        "algorithm_id": "sha-256",
        "asset_id": ALGORITHM_ASSET,
        "key_size_bits": None,
        "operation": "sum",
        "purpose": "hashing",
        "language": "go",
        "path": f"source/{source * 64}.go",
        "line_start": line,
        "line_end": line,
        "detection_method": "ast",
        "usage_level": "observed_call",
        "confidence": "high",
        "rule_id": "DISC-GO-SUM-001",
        "evidence_hash": f"sha256:{line:064x}",
    }


class ScanEvidenceTestCase(ScanPersistenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        settings = Settings.from_env()
        password = str(uuid4())
        with patch.dict("os.environ", {"QG_SCAN_WORKER_DB_PASSWORD": password}):
            configure_scan_worker(settings)
        self.worker_database = Database(
            settings.model_copy(
                update={
                    "db_user": "quantumguard_scan_worker",
                    "db_password": SecretStr(password),
                }
            )
        )
        self.addCleanup(self.worker_database.engine.dispose)

    def publish(
        self,
        principal: Principal,
        grant: UUID,
        observations: list[dict[str, object]],
        *,
        status: Literal["completed", "partial"] = "completed",
        registry_digest: str = ALGORITHM_ASSET,
    ) -> str:
        scan_id = self.submit(principal, grant, str(uuid4())).scan_id
        worker = ScanWorker(self.worker_database, principal.organization_id)
        lease = worker.claim_next()
        assert lease is not None
        self.assertEqual(lease.scan_id, scan_id)
        scope = worker.snapshot_scope(lease)
        assert scope is not None
        self.assertTrue(worker.start_dispatch(lease, scope, lambda: None))
        report = ScannerReportV13.model_validate_json(
            json.dumps(
                {
                    "schema_version": "1.3",
                    "scanner_version": "0.4.0",
                    "snapshot_id": CERTIFICATE_ASSET,
                    "config_hash": ALGORITHM_ASSET,
                    "registry_version": "1.0.0",
                    "registry_digest": registry_digest,
                    "started_at": "2025-01-01T00:00:00Z",
                    "duration_ms": 1,
                    "status": status,
                    "coverage": {
                        "files_eligible": 1,
                        "files_analyzed": 1,
                        "files_skipped": 0,
                        "bytes_read": 32,
                        "traversal_complete": status == "completed",
                    },
                    "language_coverage": [
                        {
                            "language": language,
                            "files_eligible": int(language == "go"),
                            "files_analyzed": int(language == "go"),
                            "files_skipped": 0,
                            "parse_errors": 0,
                            "parser_failures": 0,
                            "unsupported_files": 0,
                            "limited_files": 0,
                        }
                        for language in FORMAT_NAMES
                    ],
                    "warnings": []
                    if status == "completed"
                    else [{"code": "deadline", "count": 1}],
                    "evidence": observations,
                }
            )
        )
        self.assertTrue(worker.finish_dispatch(lease, report))
        return f"/api/v1/scans/{scan_id}"


class ScanEvidenceTests(ScanEvidenceTestCase):
    def test_asset_filter_and_uuid_pagination(self) -> None:
        client, headers = self.signed_in(ANALYST_EMAIL)
        certificate = {
            **algorithm_observation(4),
            "asset_type": "certificate",
            "algorithm_id": None,
            "asset_id": CERTIFICATE_ASSET,
            "operation": "certificate_metadata",
            "purpose": "unknown",
            "language": "certificate",
            "path": "source/" + "b" * 64 + ".pem",
            "detection_method": "certificate",
            "usage_level": "configured",
            "certificate": {
                "public_key_algorithm": "ed25519",
                "signature_algorithm": "ed25519",
                "not_before": "2025-01-01T00:00:00Z",
                "not_after": "2030-01-01T00:00:00Z",
                "is_ca": False,
            },
        }
        scan = self.publish(
            self.alpha,
            self.alpha_grant,
            [algorithm_observation(line) for line in (1, 2, 3)] + [certificate],
        )
        path = f"{scan}/evidence"
        complete = client.get(path, headers=headers)
        self.assertEqual(complete.status_code, 200, complete.text)
        self.assertEqual(complete.headers["Cache-Control"], "private, no-store")
        items = complete.json()["items"]
        self.assertEqual(len(items), 4)
        self.assertEqual(
            [item["id"] for item in items], sorted(item["id"] for item in items)
        )
        certificate_items = [
            item
            for item in items
            if item["observation"]["asset_id"] == CERTIFICATE_ASSET
        ]
        self.assertEqual(
            certificate_items[0]["observation"]["certificate"],
            certificate["certificate"],
        )
        expected = [
            item for item in items if item["observation"]["asset_id"] == ALGORITHM_ASSET
        ]

        filters: dict[str, str | int] = {"asset_id": ALGORITHM_ASSET, "limit": 2}
        first = client.get(path, headers=headers, params=filters)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.json()["items"], expected[:2])
        cursor = first.json()["next_cursor"]
        self.assertIsNotNone(cursor)
        second = client.get(
            path, headers=headers, params={**filters, "limit": 1, "cursor": cursor}
        )
        self.assertEqual(second.json(), {"items": expected[2:], "next_cursor": None})
        self.assertEqual(
            client.get(path, headers=headers, params=filters).json(), first.json()
        )

        for altered in (CERTIFICATE_ASSET, None):
            query = {"cursor": cursor}
            if altered is not None:
                query["asset_id"] = altered
            denied = client.get(path, headers=headers, params=query)
            self.assertEqual(
                (denied.status_code, denied.json()["code"]), (422, "invalid_cursor")
            )
        other = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(5)])
        denied = client.get(
            f"{other}/evidence", headers=headers, params={**filters, "cursor": cursor}
        )
        self.assertEqual(
            (denied.status_code, denied.json()["code"]), (422, "invalid_cursor")
        )
        empty = client.get(
            path, headers=headers, params={"asset_id": "sha256:" + "f" * 64}
        )
        self.assertEqual(empty.status_code, 200)
        self.assertEqual(empty.json(), {"items": [], "next_cursor": None})
        invalid = client.get(path, headers=headers, params={"asset_id": "not-a-digest"})
        self.assertEqual(
            (invalid.status_code, invalid.json()["code"]), (422, "validation_error")
        )
        with (
            self.assertRaises(DBAPIError) as denied_write,
            self.worker_database.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(
                text("""
                INSERT INTO quantumguard.scan_evidence (organization_id, scan_id, observation)
                VALUES (:org, :id, CAST(:observation AS jsonb))
                """),
                {
                    "org": self.alpha.organization_id,
                    "id": UUID(scan.rsplit("/", 1)[1]),
                    "observation": json.dumps(algorithm_observation(6)),
                },
            )
        self.assertEqual(
            getattr(denied_write.exception.orig, "sqlstate", None), "42501"
        )

    def test_organization_isolation_with_the_same_asset_id(self) -> None:
        alpha, alpha_headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        first = self.publish(
            self.alpha,
            self.alpha_grant,
            [algorithm_observation(1), algorithm_observation(2)],
        )
        second = self.publish(
            self.beta, self.beta_grant, [algorithm_observation(3, "b")]
        )
        filters: dict[str, str | int] = {"asset_id": ALGORITHM_ASSET, "limit": 1}
        alpha_page = alpha.get(
            f"{first}/evidence", headers=alpha_headers, params=filters
        )
        self.assertEqual(alpha_page.status_code, 200, alpha_page.text)
        cursor = alpha_page.json()["next_cursor"]
        self.assertIsNotNone(cursor)
        beta_page = beta.get(f"{second}/evidence", headers=beta_headers, params=filters)
        self.assertEqual(beta_page.status_code, 200, beta_page.text)
        self.assertEqual(beta_page.json()["items"][0]["observation"]["line_start"], 3)
        self.assertIsNone(beta_page.json()["next_cursor"])

        foreign = beta.get(
            f"{first}/evidence",
            headers=beta_headers,
            params={**filters, "cursor": cursor},
        )
        missing = beta.get(
            f"/api/v1/scans/{uuid4()}/evidence", headers=beta_headers, params=filters
        )
        self.assertEqual((foreign.status_code, missing.status_code), (404, 404))
        for field in ("status", "code", "title", "detail", "type"):
            self.assertEqual(foreign.json()[field], missing.json()[field])
        self.assertNotIn(ALGORITHM_ASSET, foreign.text)
        reused = beta.get(
            f"{second}/evidence",
            headers=beta_headers,
            params={**filters, "cursor": cursor},
        )
        self.assertEqual(
            (reused.status_code, reused.json()["code"]), (422, "invalid_cursor")
        )
        with self.runtime.transaction() as session:
            context_value(session, "organization", self.beta.organization_id)
            visible = session.scalars(
                text("SELECT organization_id FROM quantumguard.scan_evidence")
            ).all()
        self.assertEqual(visible, [self.beta.organization_id])

    def test_expired_evidence_returns_gone_before_and_after_purge(self) -> None:
        client, headers = self.signed_in()
        scan = self.publish(
            self.alpha,
            self.alpha_grant,
            [algorithm_observation(1), algorithm_observation(2)],
            status="partial",
        )
        path = f"{scan}/evidence"
        page = client.get(path, headers=headers, params={"limit": 1})
        self.assertEqual(page.status_code, 200, page.text)
        cursor = page.json()["next_cursor"]
        self.assertIsNotNone(cursor)
        params = {
            "scan_id": UUID(scan.rsplit("/", 1)[1]),
            "org": self.alpha.organization_id,
        }
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_runs SET evidence_expires_at = now() - interval '1 second'
                WHERE organization_id = :org AND scan_id = :scan_id
                """),
                params,
            )
            self.assertTrue(
                session.scalar(
                    text("""
                SELECT expires_at > now() FROM quantumguard.scan_reports
                WHERE organization_id = :org AND scan_id = :scan_id
                """),
                    params,
                )
            )
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_evidence")),
                2,
            )
        with self.runtime.transaction() as session:
            context_value(session, "organization", self.alpha.organization_id)
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_evidence")),
                0,
            )
        for query in ({}, {"cursor": cursor}, {"asset_id": ALGORITHM_ASSET}):
            expired = client.get(path, headers=headers, params=query)
            self.assertEqual(
                (expired.status_code, expired.json()["code"]), (410, "evidence_expired")
            )
            self.assertEqual(
                expired.headers["Content-Type"], "application/problem+json"
            )
            self.assertNotIn("items", expired.json())
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        self.assertEqual(beta.get(path, headers=beta_headers).status_code, 404)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                DELETE FROM quantumguard.scan_reports WHERE organization_id = :org AND scan_id = :scan_id
                """),
                params,
            )
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_evidence")),
                0,
            )
        self.assertEqual(client.get(path, headers=headers).status_code, 410)
        details = client.get(scan, headers=headers)
        self.assertEqual(details.status_code, 200, details.text)
        self.assertEqual(
            (details.json()["status"], details.json()["evidence_status"]),
            ("partial", "expired"),
        )

    def test_empty_reports_and_scans_without_published_evidence(self) -> None:
        client, headers = self.signed_in()
        empty = self.publish(self.alpha, self.alpha_grant, [])
        page = client.get(f"{empty}/evidence", headers=headers)
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(page.json(), {"items": [], "next_cursor": None})

        queued = self.submit(self.alpha, self.alpha_grant, "no-evidence").scan_id
        path = f"/api/v1/scans/{queued}"
        response = client.get(f"{path}/evidence", headers=headers)
        self.assertEqual(
            (response.status_code, response.json()["code"]),
            (409, "evidence_unavailable"),
        )
        self.assertEqual(
            client.post(f"{path}/cancel", headers=headers).status_code, 200
        )
        response = client.get(f"{path}/evidence", headers=headers)
        self.assertEqual(
            (response.status_code, response.json()["code"]),
            (409, "evidence_unavailable"),
        )
