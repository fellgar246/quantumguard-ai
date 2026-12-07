import json
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.access import context_value
from app.database import Database
from app.evidence_retention import SCAN_RETENTION_ROLE, purge_expired_evidence
from app.provision import configure_scan_retention
from app.risk.catalog import Catalog, content_digest, load_catalog
from app.risk.policy_store import register_catalog
from app.scanner_contract import DiscoveryEvidence
from app.settings import Settings
from integration.test_scan_evidence import ScanEvidenceTestCase, algorithm_observation
from integration.test_scan_jobs import ANALYST_EMAIL
from integration.test_tls_scans import ROUTE as TLS_ROUTE
from integration.test_tls_scans import TLSScanTestCase

ASSESSMENTS = "/api/v1/assessments"
ACTIVATIONS = "/api/v1/risk-catalog/activations"
ACTIVE = "/api/v1/risk-catalog/active"


class RiskAssessmentTestCase(ScanEvidenceTestCase, TLSScanTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.catalog = load_catalog(Path("/risk-rules/catalog.v1.yaml"))
        self.selection = {
            "version": self.catalog.version,
            "digest": register_catalog(self.owner, self.catalog),
        }

    def activate(
        self,
        client: TestClient,
        headers: dict[str, str],
        selection: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        response = client.post(
            ACTIVATIONS, headers=headers, json=selection or self.selection
        )
        self.assertEqual(response.status_code, 201, response.text)
        value: dict[str, Any] = response.json()
        return value

    def activate_critical_catalog(
        self, client: TestClient, headers: dict[str, str]
    ) -> None:
        data = self.catalog.model_dump(mode="json")
        data["version"] = "1.0.1"
        rule = next(rule for rule in data["rules"] if rule["id"] == "CRYPTO-001")
        rule.update(version="1.0.1", base_severity="critical")
        catalog = Catalog.model_validate_json(json.dumps(data))
        self.activate(
            client,
            headers,
            {
                "version": catalog.version,
                "digest": register_catalog(self.owner, catalog),
            },
        )

    def create(
        self,
        client: TestClient,
        headers: dict[str, str],
        payload: dict[str, object],
    ) -> dict[str, Any]:
        response = client.post(ASSESSMENTS, headers=headers, json=payload)
        self.assertEqual(response.status_code, 201, response.text)
        value: dict[str, Any] = response.json()
        self.assertEqual(response.headers["location"], f"{ASSESSMENTS}/{value['id']}")
        return value

    def scan_payload(
        self, client: TestClient, headers: dict[str, str], scan: str
    ) -> dict[str, object]:
        response = client.get(scan, headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        return {
            "application_id": data["scope"]["application_id"],
            "scan_id": data["id"],
        }

    def publish_inventory(self) -> str:
        return self.publish(
            self.alpha,
            self.alpha_grant,
            [
                algorithm_observation(1)
                | {"algorithm_id": "md5", "purpose": "signature", "operation": "sign"},
                algorithm_observation(2)
                | {
                    "asset_id": "sha256:" + "c" * 64,
                    "algorithm_id": "rsa",
                    "purpose": "signature",
                    "operation": "sign",
                },
            ],
        )


class RiskAssessmentTests(RiskAssessmentTestCase):
    def test_mixed_assessment_is_traceable_to_sources_policy_and_audit(self) -> None:
        admin, headers = self.signed_in(organization_id=self.alpha.organization_id)
        analyst, analyst_headers = self.signed_in(ANALYST_EMAIL)
        activation = self.activate(admin, headers)
        scan = self.publish_inventory()
        payload = self.scan_payload(admin, headers, scan)
        grant = self.endpoint_grant(
            admin,
            headers,
            self.alpha,
            application_id=UUID(str(payload["application_id"])),
        )
        tls_job_id = self.enqueue(admin, headers, grant)
        self.assertTrue(self.run_job(tls_job_id, self.fixture_result))
        payload["tls_scan_ids"] = [str(tls_job_id)]
        with self.assertLogs("uvicorn.error.quantumguard.risk", level="INFO") as telemetry:
            assessment = self.create(analyst, analyst_headers, payload)
        event = telemetry.output[0]
        self.assertIn(f"correlation_id={assessment['correlation_id']}", event)
        self.assertIn("policy_version=1.0.0 rule_count=10 latency_ms=", event)
        self.assertNotIn("source/", event)
        self.assertEqual(assessment["policy"], activation)
        self.assertEqual(assessment["finding_count"], 3)
        self.assertEqual(
            assessment["approved_snapshot"],
            admin.get(scan, headers=headers).json()["scope"]["snapshot"],
        )
        result_url = f"{ASSESSMENTS}/{assessment['id']}"
        self.assertEqual(admin.get(result_url, headers=headers).json(), assessment)

        observations = admin.get(f"{scan}/evidence", headers=headers).json()["items"]
        inventory = {
            row["observation"]["evidence_hash"]: row["observation"]
            for row in observations
        }
        tls = admin.get(f"{TLS_ROUTE}/{tls_job_id}", headers=headers).json()["attempt"]
        self.assertEqual(
            assessment["tls_sources"],
            [{"tls_scan_id": str(tls_job_id), "attempt_id": tls["id"]}],
        )
        findings = admin.get(f"{result_url}/findings", headers=headers)
        self.assertEqual(findings.status_code, 200, findings.text)
        self.assertEqual(findings.headers["cache-control"], "private, no-store")
        self.assertNotIn("source/", findings.text)
        self.assertEqual(
            {row["rule_id"] for row in findings.json()["items"]},
            {"CRYPTO-001", "PQC-003", "PQC-007"},
        )
        for row in findings.json()["items"]:
            with self.subTest(rule=row["rule_id"]):
                evidence = row["evidence"]
                self.assertTrue(
                    row["rationale"] and row["references"] and row["matched_facts"]
                )
                rule = next(
                    rule for rule in self.catalog.rules if rule.id == row["rule_id"]
                )
                self.assertEqual(row["rule_version"], rule.version)
                self.assertEqual(row["rationale"], rule.rationale)
                if evidence["source"] == "inventory":
                    record = DiscoveryEvidence.model_validate_json(
                        json.dumps(inventory[evidence["evidence_hash"]])
                    )
                    self.assertEqual(evidence["scan_id"], assessment["scan_id"])
                    self.assertEqual(
                        evidence["snapshot_id"],
                        assessment["inventory_coverage"]["snapshot_id"],
                    )
                    self.assertEqual(evidence["asset_id"], record.asset_id)
                    self.assertEqual(
                        evidence["evidence_digest"],
                        content_digest(record.model_dump(mode="json")),
                    )
                else:
                    self.assertEqual(evidence["attempt_id"], tls["id"])
                    self.assertEqual(evidence["tls_scan_id"], str(tls_job_id))
                    self.assertEqual(
                        evidence["evidence_digest"], content_digest(tls["evidence"])
                    )
                    self.assertEqual(
                        row["observed_facts"]["handshake_authentication"], "unknown"
                    )
        with self.owner.transaction() as session:
            events = (
                session.execute(
                    text("""
                SELECT event_type, resource_id, actor_id, correlation_id FROM quantumguard.audit_events
                WHERE organization_id = :org AND resource_id IN (:activation, :assessment)
            """),
                    {
                        "org": self.alpha.organization_id,
                        "activation": UUID(activation["id"]),
                        "assessment": UUID(assessment["id"]),
                    },
                )
                .mappings()
                .all()
            )
        indexed = {event["event_type"]: event for event in events}
        self.assertEqual(
            indexed["risk.catalog_activated"]["actor_id"], self.alpha.user_id
        )
        self.assertEqual(
            indexed["assessment.created"]["actor_id"], self.analyst.user_id
        )
        self.assertEqual(
            str(indexed["assessment.created"]["correlation_id"]),
            assessment["correlation_id"],
        )

    def test_activation_is_independent_and_historical_results_survive_reactivation(
        self,
    ) -> None:
        alpha, headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        scan = self.publish_inventory()
        payload = self.scan_payload(alpha, headers, scan)
        self.assertEqual(
            alpha.post(ASSESSMENTS, headers=headers, json=payload).json()["code"],
            "risk_catalog_inactive",
        )
        first_activation = self.activate(alpha, headers)
        self.assertEqual(beta.get(ACTIVE, headers=beta_headers).status_code, 409)
        beta_activation = self.activate(beta, beta_headers)
        first = self.create(alpha, headers, payload)
        old_url = f"{ASSESSMENTS}/{first['id']}/findings"
        historical = alpha.get(old_url, headers=headers).json()

        data = self.catalog.model_dump(mode="json")
        rule = next(row for row in data["rules"] if row["id"] == "CRYPTO-001")
        rule.update(
            version="1.0.1",
            rationale="Updated synthetic guidance for the observed signature.",
        )
        with self.assertRaisesRegex(ValueError, "cannot be reused"):
            register_catalog(self.owner, Catalog.model_validate_json(json.dumps(data)))
        data["version"] = "1.0.1"
        second_catalog = Catalog.model_validate_json(json.dumps(data))
        second_digest = register_catalog(self.owner, second_catalog)
        self.assertEqual(register_catalog(self.owner, second_catalog), second_digest)
        future = self.catalog.model_dump(mode="json")
        future["version"] = "9.0.0"
        for row in future["rules"]:
            row["effective_date"] = "2099-01-01"
        future_catalog = Catalog.model_validate_json(json.dumps(future))
        denied = alpha.post(
            ACTIVATIONS,
            headers=headers,
            json={
                "version": future_catalog.version,
                "digest": register_catalog(self.owner, future_catalog),
            },
        )
        self.assertEqual(
            (denied.status_code, denied.json()["code"]),
            (409, "risk_catalog_not_effective"),
        )
        self.assertEqual(alpha.get(ACTIVE, headers=headers).json(), first_activation)
        second_activation = self.activate(
            alpha, headers, {"version": "1.0.1", "digest": second_digest}
        )
        self.assertEqual(beta.get(ACTIVE, headers=beta_headers).json(), beta_activation)
        second = self.create(alpha, headers, payload)
        self.assertEqual(second["policy"], second_activation)
        self.assertEqual(second["input_digest"], first["input_digest"])
        revised = alpha.get(
            f"{ASSESSMENTS}/{second['id']}/findings", headers=headers
        ).json()
        revised_md5 = next(
            row for row in revised["items"] if row["rule_id"] == "CRYPTO-001"
        )
        self.assertEqual(revised_md5["rule_version"], "1.0.1")
        self.assertEqual(revised_md5["rationale"], rule["rationale"])
        self.assertEqual(alpha.get(old_url, headers=headers).json(), historical)
        self.assertEqual(first["policy"], first_activation)
        restored = self.activate(alpha, headers)
        repeat = self.create(alpha, headers, payload)
        self.assertEqual(repeat["policy"], restored)
        self.assertEqual(
            alpha.get(f"{ASSESSMENTS}/{repeat['id']}/findings", headers=headers).json(),
            historical,
        )

    def test_scope_masks_foreign_sources_results_and_cursors_and_enforces_roles(
        self,
    ) -> None:
        alpha, headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        analyst, analyst_headers = self.signed_in(ANALYST_EMAIL)
        self.activate(alpha, headers)
        self.activate(beta, beta_headers)
        self.assertEqual(
            analyst.post(
                ACTIVATIONS, headers=analyst_headers, json=self.selection
            ).status_code,
            403,
        )
        self.assertEqual(
            alpha.post(
                ACTIVATIONS,
                headers=headers,
                json=self.selection | {"digest": "sha256:" + "e" * 64},
            ).status_code,
            404,
        )
        scan = self.publish_inventory()
        payload = self.scan_payload(alpha, headers, scan)
        assessment = self.create(alpha, headers, payload)
        url = f"{ASSESSMENTS}/{assessment['id']}"
        self.assertEqual(beta.get(url, headers=beta_headers).status_code, 404)
        self.assertEqual(
            beta.get(f"{url}/findings", headers=beta_headers).status_code, 404
        )
        self.assertEqual(
            beta.post(ASSESSMENTS, headers=beta_headers, json=payload).status_code, 404
        )

        beta_scan = self.publish(self.beta, self.beta_grant, [algorithm_observation(7)])
        beta_payload = self.scan_payload(beta, beta_headers, beta_scan)
        self.assertEqual(
            beta.post(
                ASSESSMENTS,
                headers=beta_headers,
                json=beta_payload | {"scan_id": payload["scan_id"]},
            ).status_code,
            404,
        )
        beta_assessment = self.create(beta, beta_headers, beta_payload)
        with self.runtime.transaction() as session:
            context_value(session, "organization", self.beta.organization_id)
            self.assertEqual(
                session.execute(text("SELECT id FROM quantumguard.risk_assessments"))
                .scalars()
                .all(),
                [UUID(beta_assessment["id"])],
            )
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.risk_findings")),
                0,
            )
            self.assertEqual(
                session.scalar(
                    text("SELECT count(*) FROM quantumguard.risk_catalog_activations")
                ),
                1,
            )

        first_page = alpha.get(
            f"{url}/findings", headers=headers, params={"limit": 1}
        ).json()
        cursor = first_page["next_cursor"]
        self.assertIsNotNone(cursor)
        second_page = alpha.get(
            f"{url}/findings", headers=headers, params={"cursor": cursor}
        ).json()
        self.assertIsNone(second_page["next_cursor"])
        self.assertNotEqual(first_page["items"], second_page["items"])
        self.assertEqual(
            beta.get(
                f"{ASSESSMENTS}/{beta_assessment['id']}/findings",
                headers=beta_headers,
                params={"cursor": cursor},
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
        self.assertEqual(
            analyst.get(f"{url}/findings", headers=analyst_headers).status_code, 403
        )
        self.assertEqual(
            analyst.post(
                ASSESSMENTS, headers=analyst_headers, json=payload
            ).status_code,
            403,
        )

    def test_expired_evidence_blocks_new_assessment_and_history_is_immutable(
        self,
    ) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate(client, headers)
        scan = self.publish_inventory()
        payload = self.scan_payload(client, headers, scan)
        assessment = self.create(client, headers, payload)
        url = f"{ASSESSMENTS}/{assessment['id']}/findings"
        historical = client.get(url, headers=headers).json()
        with self.owner.transaction() as session:
            session.execute(
                text(
                    "UPDATE quantumguard.scan_runs SET evidence_expires_at = now() - interval '1 second' WHERE scan_id = :scan"
                ),
                {"scan": UUID(str(payload["scan_id"]))},
            )
            session.execute(
                text(
                    "UPDATE quantumguard.scan_reports SET expires_at = now() - interval '1 second' WHERE scan_id = :scan"
                ),
                {"scan": UUID(str(payload["scan_id"]))},
            )
        settings = Settings.from_env()
        password = str(uuid4())
        with patch.dict("os.environ", {"QG_SCAN_RETENTION_DB_PASSWORD": password}):
            configure_scan_retention(settings)
        retention = Database(
            settings.model_copy(
                update={
                    "db_user": SCAN_RETENTION_ROLE,
                    "db_password": SecretStr(password),
                }
            )
        )
        self.addCleanup(retention.engine.dispose)
        self.assertEqual(
            purge_expired_evidence(retention, self.alpha.organization_id), 1
        )
        expired = client.post(ASSESSMENTS, headers=headers, json=payload)
        self.assertEqual(
            (expired.status_code, expired.json()["code"]), (410, "evidence_expired")
        )
        self.assertEqual(client.get(url, headers=headers).json(), historical)
        with self.assertRaises(DBAPIError), self.runtime.transaction() as session:
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(
                text("UPDATE quantumguard.risk_findings SET finding = '{}'::jsonb")
            )

    def test_missing_or_mismatched_tls_source_cannot_produce_partial_assessment(
        self,
    ) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate(client, headers)
        scan = self.publish_inventory()
        payload = self.scan_payload(client, headers, scan)
        other = self.publish(self.alpha, self.other_grant, [algorithm_observation(9)])
        other_application = UUID(
            str(self.scan_payload(client, headers, other)["application_id"])
        )
        other_grant = self.endpoint_grant(
            client, headers, self.alpha, application_id=other_application
        )
        other_tls = self.enqueue(client, headers, other_grant)
        self.assertEqual(
            client.post(
                ASSESSMENTS,
                headers=headers,
                json=payload | {"tls_scan_ids": [str(other_tls)]},
            ).status_code,
            404,
        )
        grant = self.endpoint_grant(
            client,
            headers,
            self.alpha,
            application_id=UUID(str(payload["application_id"])),
        )
        queued = self.enqueue(client, headers, grant)
        response = client.post(
            ASSESSMENTS, headers=headers, json=payload | {"tls_scan_ids": [str(queued)]}
        )
        self.assertEqual(
            (response.status_code, response.json()["code"]),
            (409, "evidence_unavailable"),
        )
        with self.owner.transaction() as session:
            self.assertEqual(
                session.scalar(
                    text("SELECT count(*) FROM quantumguard.risk_assessments")
                ),
                0,
            )
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.risk_findings")),
                0,
            )

    def test_failed_finding_insert_rolls_back_the_assessment(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate(client, headers)
        payload = self.scan_payload(client, headers, self.publish_inventory())
        existing = self.create(client, headers, payload)
        findings_response = client.get(
            f"{ASSESSMENTS}/{existing['id']}/findings", headers=headers
        ).json()
        record = findings_response["items"][0]
        with patch(
            "app.risk.routes.evaluate",
            return_value={
                "input_digest": existing["input_digest"],
                "inventory_coverage": existing["inventory_coverage"],
                "findings": [record, record],
            },
        ):
            rejected = client.post(ASSESSMENTS, headers=headers, json=payload)
        self.assertEqual(
            (rejected.status_code, rejected.json()["code"]), (500, "internal_error")
        )
        with self.owner.transaction() as session:
            self.assertEqual(
                session.scalar(
                    text("SELECT count(*) FROM quantumguard.risk_assessments")
                ),
                1,
            )
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.risk_findings")),
                existing["finding_count"],
            )
