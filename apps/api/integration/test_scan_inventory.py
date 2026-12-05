from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text

from integration.test_scan_evidence import (
    ALGORITHM_ASSET,
    CERTIFICATE_ASSET,
    ScanEvidenceTestCase,
    algorithm_observation,
)
from integration.test_scan_jobs import ANALYST_EMAIL

LIBRARY_ASSET = "sha256:" + "1" * 64
SECOND_ALGORITHM_ASSET = "sha256:" + "c" * 64
PROTOCOL_ASSET = "sha256:" + "d" * 64


class ScanInventoryTests(ScanEvidenceTestCase):
    def inventory_selection(
        self, client: TestClient, headers: dict[str, str], scan: str
    ) -> tuple[str, dict[str, str | int]]:
        details = client.get(scan, headers=headers)
        self.assertEqual(details.status_code, 200, details.text)
        application = details.json()["scope"]["application_id"]
        return f"/api/v1/applications/{application}/inventory", {
            "scan_id": details.json()["id"]
        }

    def test_asset_types_pagination_and_distinct_counts(self) -> None:
        client, headers = self.signed_in(ANALYST_EMAIL)
        duplicate = algorithm_observation(1)
        records = [
            duplicate,
            duplicate,
            {**algorithm_observation(2), "usage_level": "imported"},
            algorithm_observation(3, "b"),
            {
                **algorithm_observation(4),
                "asset_id": SECOND_ALGORITHM_ASSET,
                "algorithm_id": "aes",
                "key_size_bits": 256,
                "parameter_set": "aes-256",
                "purpose": "encryption",
            },
            {
                **algorithm_observation(5),
                "asset_type": "library",
                "asset_id": LIBRARY_ASSET,
                "algorithm_id": None,
                "library_id": "npm:@noble/hashes",
                "operation": "unknown",
                "purpose": "unknown",
                "language": "npm_manifest",
                "detection_method": "manifest",
                "usage_level": "declared_dependency",
            },
            {
                **algorithm_observation(6),
                "asset_type": "tls_protocol",
                "asset_id": PROTOCOL_ASSET,
                "algorithm_id": None,
                "protocol": "tls-1-3",
                "operation": "protocol_configuration",
                "detection_method": "configuration",
                "usage_level": "configured",
            },
            {
                **algorithm_observation(7),
                "asset_type": "certificate",
                "asset_id": CERTIFICATE_ASSET,
                "algorithm_id": None,
                "operation": "certificate_metadata",
                "detection_method": "certificate",
                "usage_level": "configured",
                "certificate": {
                    "public_key_algorithm": "ed25519",
                    "signature_algorithm": "ed25519",
                    "not_before": "2025-01-01T00:00:00Z",
                    "not_after": "2030-01-01T00:00:00Z",
                    "is_ca": False,
                },
            },
        ]
        scan = self.publish(self.alpha, self.alpha_grant, records, status="partial")
        path, params = self.inventory_selection(client, headers, scan)
        complete = client.get(path, headers=headers, params=params)
        self.assertEqual(complete.status_code, 200, complete.text)
        self.assertEqual(complete.headers["Cache-Control"], "private, no-store")
        body = complete.json()
        self.assertEqual(body["scan_id"], params["scan_id"])
        self.assertEqual(body["scan_status"], "partial")
        details = client.get(scan, headers=headers).json()
        self.assertEqual(body["snapshot"], details["scope"]["snapshot"])
        self.assertNotEqual(
            body["snapshot"], details["report"]["processed_manifest_digest"]
        )
        self.assertIsNone(body["next_cursor"])

        rows = {item["asset_id"]: item for item in body["items"]}
        self.assertEqual(
            list(rows),
            sorted(
                [
                    LIBRARY_ASSET,
                    ALGORITHM_ASSET,
                    CERTIFICATE_ASSET,
                    SECOND_ALGORITHM_ASSET,
                    PROTOCOL_ASSET,
                ]
            ),
        )
        self.assertEqual(
            rows[ALGORITHM_ASSET],
            {
                "asset_id": ALGORITHM_ASSET,
                "asset_type": "algorithm",
                "label": "sha-256 (hashing)",
                "source_count": 2,
                "usage_count": 3,
                "usage_levels": ["imported", "observed_call"],
            },
        )
        for asset, kind, label in (
            (SECOND_ALGORITHM_ASSET, "algorithm", "aes aes-256 256-bit (encryption)"),
            (LIBRARY_ASSET, "library", "npm:@noble/hashes"),
            (CERTIFICATE_ASSET, "certificate", "Certificate (ed25519)"),
            (PROTOCOL_ASSET, "tls_protocol", "tls-1-3"),
        ):
            item = rows[asset]
            self.assertEqual((item["asset_type"], item["label"]), (kind, label))
            self.assertEqual((item["source_count"], item["usage_count"]), (1, 1))
        for kind, asset in (
            ("library", LIBRARY_ASSET),
            ("certificate", CERTIFICATE_ASSET),
            ("tls_protocol", PROTOCOL_ASSET),
        ):
            result = client.get(
                path, headers=headers, params={**params, "asset_type": kind}
            )
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json()["items"], [rows[asset]])

        filters = {**params, "asset_type": "algorithm", "limit": 1}
        first = client.get(path, headers=headers, params=filters)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.json()["items"], [rows[ALGORITHM_ASSET]])
        cursor = first.json()["next_cursor"]
        self.assertIsNotNone(cursor)
        second = client.get(path, headers=headers, params={**filters, "cursor": cursor})
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(second.json()["items"], [rows[SECOND_ALGORITHM_ASSET]])
        self.assertIsNone(second.json()["next_cursor"])
        changed = client.get(
            path,
            headers=headers,
            params={**filters, "asset_type": "library", "cursor": cursor},
        )
        self.assertEqual(
            (changed.status_code, changed.json()["code"]), (422, "invalid_cursor")
        )
        malformed = client.get(
            path, headers=headers, params={**params, "asset_type": "other"}
        )
        self.assertEqual(
            (malformed.status_code, malformed.json()["code"]), (422, "validation_error")
        )
        self.assertEqual(client.get(path, headers=headers).status_code, 422)

    def test_inventory_isolated_by_organization_application_and_scan(self) -> None:
        alpha, headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        first = self.publish(
            self.alpha,
            self.alpha_grant,
            [
                algorithm_observation(1),
                algorithm_observation(2),
                {**algorithm_observation(3), "asset_id": SECOND_ALGORITHM_ASSET},
            ],
        )
        same_application = self.publish(
            self.alpha, self.alpha_grant, [algorithm_observation(4)]
        )
        different_application = self.publish(
            self.alpha, self.other_grant, [algorithm_observation(5)]
        )
        foreign = self.publish(
            self.beta, self.beta_grant, [algorithm_observation(6, "b")]
        )
        path, query = self.inventory_selection(alpha, headers, first)
        other_path, other_query = self.inventory_selection(
            alpha, headers, different_application
        )
        beta_path, beta_query = self.inventory_selection(beta, beta_headers, foreign)

        first_page = alpha.get(path, headers=headers, params={**query, "limit": 1})
        self.assertEqual(first_page.status_code, 200, first_page.text)
        self.assertEqual(first_page.json()["items"][0]["usage_count"], 2)
        cursor = first_page.json()["next_cursor"]
        self.assertIsNotNone(cursor)
        _, next_query = self.inventory_selection(alpha, headers, same_application)
        independent = alpha.get(path, headers=headers, params=next_query)
        self.assertEqual(independent.status_code, 200, independent.text)
        self.assertEqual(independent.json()["items"][0]["usage_count"], 1)
        wrong_scan = alpha.get(
            path, headers=headers, params={**next_query, "cursor": cursor}
        )
        self.assertEqual(
            (wrong_scan.status_code, wrong_scan.json()["code"]), (422, "invalid_cursor")
        )
        wrong_application_cursor = alpha.get(
            other_path, headers=headers, params={**other_query, "cursor": cursor}
        )
        self.assertEqual(
            (
                wrong_application_cursor.status_code,
                wrong_application_cursor.json()["code"],
            ),
            (422, "invalid_cursor"),
        )
        beta_page = beta.get(beta_path, headers=beta_headers, params=beta_query)
        self.assertEqual(beta_page.status_code, 200, beta_page.text)
        self.assertEqual(
            [item["asset_id"] for item in beta_page.json()["items"]], [ALGORITHM_ASSET]
        )
        self.assertEqual(beta_page.json()["items"][0]["usage_count"], 1)

        denied = [
            beta.get(path, headers=beta_headers, params={**query, "cursor": cursor}),
            alpha.get(beta_path, headers=headers, params=beta_query),
            alpha.get(other_path, headers=headers, params=query),
            alpha.get(path, headers=headers, params={**query, "scan_id": str(uuid4())}),
        ]
        for response in denied:
            self.assertEqual(
                (response.status_code, response.json()["code"]), (404, "not_found")
            )
            for field in ("status", "code", "title", "detail", "type"):
                self.assertEqual(response.json()[field], denied[-1].json()[field])

    def test_expired_inventory_returns_gone_with_or_without_retained_rows(self) -> None:
        client, headers = self.signed_in()
        scan = self.publish(
            self.alpha,
            self.alpha_grant,
            [
                algorithm_observation(1),
                {**algorithm_observation(2), "asset_id": SECOND_ALGORITHM_ASSET},
            ],
        )
        path, params = self.inventory_selection(client, headers, scan)
        query = {**params, "asset_type": "algorithm", "limit": 1}
        response = client.get(path, headers=headers, params=query)
        self.assertEqual(response.status_code, 200, response.text)
        cursor = response.json()["next_cursor"]
        self.assertIsNotNone(cursor)

        keys = {"org": self.alpha.organization_id, "scan": UUID(str(params["scan_id"]))}
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_runs SET evidence_expires_at = now() - interval '1 second'
                WHERE organization_id = :org AND scan_id = :scan
                """),
                keys,
            )
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_evidence")),
                2,
            )
        for attempt in (params, {**query, "cursor": cursor}):
            response = client.get(path, headers=headers, params=attempt)
            self.assertEqual(
                (response.status_code, response.json()["code"]),
                (410, "evidence_expired"),
            )
            self.assertEqual(
                response.headers["Content-Type"], "application/problem+json"
            )
            self.assertNotIn("items", response.json())

        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        self.assertEqual(
            beta.get(path, headers=beta_headers, params=params).status_code, 404
        )
        with self.owner.transaction() as session:
            session.execute(
                text("""
                DELETE FROM quantumguard.scan_reports WHERE organization_id = :org AND scan_id = :scan
                """),
                keys,
            )
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_evidence")),
                0,
            )
        self.assertEqual(
            client.get(path, headers=headers, params=params).status_code, 410
        )
        self.assertEqual(
            client.get(scan, headers=headers).json()["evidence_status"], "expired"
        )

    def test_empty_inventory_and_unpublished_scan(self) -> None:
        client, headers = self.signed_in()
        scan = self.publish(self.alpha, self.alpha_grant, [])
        path, params = self.inventory_selection(client, headers, scan)
        result = client.get(
            path, headers=headers, params={**params, "asset_type": "library"}
        )
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["items"], [])
        self.assertIsNone(result.json()["next_cursor"])
        pending = self.submit(self.alpha, self.alpha_grant, "inventory-pending").scan_id
        result = client.get(path, headers=headers, params={"scan_id": str(pending)})
        self.assertEqual(
            (result.status_code, result.json()["code"]), (409, "evidence_unavailable")
        )
