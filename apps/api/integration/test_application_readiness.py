import json
from datetime import date, timedelta
from typing import Any
from unittest.mock import patch
from uuid import UUID

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.access import context_value
from app.risk.catalog import Catalog
from app.risk.policy_store import register_catalog
from integration.test_risk_assessments import ASSESSMENTS, RiskAssessmentTestCase
from integration.test_scan_evidence import algorithm_observation
from integration.test_scan_jobs import ANALYST_EMAIL


class ApplicationReadinessTests(RiskAssessmentTestCase):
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

    def read_readiness(
        self, client: TestClient, headers: dict[str, str], application_id: object
    ) -> dict[str, Any]:
        response = client.get(
            f"/api/v1/applications/{application_id}/readiness", headers=headers
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        result: dict[str, Any] = response.json()
        self.assertEqual(result["application_id"], str(application_id))
        return result

    def critical_ids(
        self, client: TestClient, headers: dict[str, str], assessment_id: str
    ) -> list[str]:
        response = client.get(
            f"{ASSESSMENTS}/{assessment_id}/findings", headers=headers
        )
        self.assertEqual(response.status_code, 200, response.text)
        return sorted(
            finding["id"]
            for finding in response.json()["items"]
            if finding["base_severity"] == "critical"
        )

    def test_isolation_between_organizations_and_applications_and_read_permissions(
        self,
    ) -> None:
        alpha, headers = self.signed_in(organization_id=self.alpha.organization_id)
        analyst, analyst_headers = self.signed_in(ANALYST_EMAIL)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        self.activate_critical_catalog(alpha, headers)
        self.activate(beta, beta_headers)
        payload = self.scan_payload(alpha, headers, self.publish_inventory())
        other = self.scan_payload(
            alpha, headers, self.publish(self.alpha, self.other_grant, [])
        )
        beta_payload = self.scan_payload(
            beta,
            beta_headers,
            self.publish(
                self.beta,
                self.beta_grant,
                [algorithm_observation(8) | {"operation": "digest"}],
            ),
        )
        alpha_assessment = self.create(alpha, headers, payload)
        beta_assessment = self.create(beta, beta_headers, beta_payload)

        application_id = payload["application_id"]
        alpha_readiness = self.read_readiness(analyst, analyst_headers, application_id)
        self.assertEqual(alpha_readiness["critical_finding_count"], 1)
        self.assertEqual(alpha_readiness["assessment"]["id"], alpha_assessment["id"])
        self.assertEqual(
            self.read_readiness(alpha, headers, other["application_id"])["assessment"],
            None,
        )
        beta_readiness = self.read_readiness(
            beta, beta_headers, beta_payload["application_id"]
        )
        self.assertEqual(beta_readiness["assessment"]["id"], beta_assessment["id"])
        self.assertEqual(beta_readiness["critical_finding_ids"], [])

        path = f"/api/v1/applications/{application_id}/readiness"
        self.assertEqual(beta.get(path, headers=beta_headers).status_code, 404)
        self.assertEqual(
            alpha.get(
                f"/api/v1/applications/{beta_payload['application_id']}/readiness",
                headers=headers,
            ).status_code,
            404,
        )
        self.assertEqual(analyst.get(path).status_code, 409)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.memberships SET role = 'viewer'
                WHERE organization_id = :org AND user_id = :user
            """),
                {"org": self.alpha.organization_id, "user": self.analyst.user_id},
            )
        self.assertEqual(analyst.get(path, headers=analyst_headers).status_code, 403)

    def test_partial_inventory_with_a_critical_finding_has_no_numeric_score(
        self,
    ) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate_critical_catalog(client, headers)
        scan = self.publish(
            self.alpha,
            self.alpha_grant,
            [
                algorithm_observation(1)
                | {"algorithm_id": "md5", "purpose": "signature", "operation": "sign"}
            ],
            status="partial",
        )
        payload = self.scan_payload(client, headers, scan)
        before = self.read_readiness(client, headers, payload["application_id"])
        self.assertEqual(before["inventory_state"], "not_assessed")
        self.assertEqual(before["status"], "insufficient_evidence")
        assessment = self.create(client, headers, payload)
        result = self.read_readiness(client, headers, payload["application_id"])
        self.assertEqual(result["status"], "insufficient_evidence")
        self.assertIsNone(result["score_basis_points"])
        self.assertEqual(result["insufficient_reason"], "missing_inventory_baseline")
        self.assertEqual(result["inventory_state"], "scope_incomplete")
        self.assertEqual(result["dimensions"]["inventory"]["eligible_units"], 0)
        self.assertEqual(result["critical_finding_count"], 1)
        self.assertEqual(
            result["critical_finding_ids"],
            self.critical_ids(client, headers, assessment["id"]),
        )

        complete = self.publish(
            self.alpha,
            self.alpha_grant,
            [
                algorithm_observation(1)
                | {"algorithm_id": "md5", "purpose": "signature", "operation": "sign"},
                algorithm_observation(2)
                | {"purpose": "unknown", "operation": "digest"},
            ],
        )
        assessment = self.create(
            client, headers, self.scan_payload(client, headers, complete)
        )
        result = self.read_readiness(client, headers, payload["application_id"])
        self.assertEqual(result["inventory_state"], "retained")
        self.assertEqual(result["weighted_coverage_basis_points"], 5250)
        self.assertEqual(
            result["insufficient_reason"], "insufficient_weighted_coverage"
        )
        self.assertIsNone(result["score_basis_points"])
        self.assertEqual(
            result["critical_finding_ids"],
            self.critical_ids(client, headers, assessment["id"]),
        )

    def test_context_prioritizes_key_establishment_and_preserves_critical_severity(
        self,
    ) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate_critical_catalog(client, headers)
        scan = self.publish(
            self.alpha,
            self.alpha_grant,
            [
                algorithm_observation(1)
                | {"algorithm_id": "md5", "purpose": "signature", "operation": "sign"},
                algorithm_observation(2)
                | {
                    "algorithm_id": "rsa",
                    "purpose": "key_establishment",
                    "operation": "encrypt",
                },
                algorithm_observation(3)
                | {"algorithm_id": "rsa", "purpose": "signature", "operation": "sign"},
            ],
        )
        payload = self.scan_payload(client, headers, scan)
        assessment = self.create(client, headers, payload)
        app_id = payload["application_id"]
        before = self.read_readiness(client, headers, app_id)
        assessed_on = date.fromisoformat(assessment["assessed_on"])
        context_url = f"/api/v1/applications/{app_id}"
        change = client.patch(
            context_url,
            headers=headers,
            json={
                "criticality": "critical",
                "environment": "Production",
                "sensitivity": "restricted",
                "confidentiality_until": (
                    assessed_on + timedelta(days=1825)
                ).isoformat(),
            },
        )
        self.assertEqual(change.status_code, 200, change.text)
        result = self.read_readiness(client, headers, app_id)
        self.assertEqual(result["priority_version"], "1.0.0")
        self.assertEqual(result["priority_context"]["exposure"], "unknown")
        critical, key_establishment, signature = result["prioritized_findings"]
        self.assertEqual(critical["base_severity"], "critical")
        self.assertEqual(result["critical_finding_ids"], [critical["finding_id"]])
        self.assertEqual(
            (key_establishment["rule_id"], key_establishment["priority_points"]),
            ("PQC-001", 390),
        )
        self.assertEqual(signature["priority_points"], 240)
        self.assertEqual(signature["base_severity"], "medium")
        self.assertEqual(key_establishment["base_severity"], "high")
        self.assertEqual(
            {adjustment["factor"] for adjustment in key_establishment["adjustments"]}
            - {adjustment["factor"] for adjustment in signature["adjustments"]},
            {"long_confidentiality_horizon", "restricted_data"},
        )
        self.assertEqual(before["score_basis_points"], result["score_basis_points"])
        change = client.patch(
            context_url,
            headers=headers,
            json={
                "confidentiality_until": (
                    assessed_on + timedelta(days=1824)
                ).isoformat(),
            },
        )
        self.assertEqual(change.status_code, 200, change.text)
        result = self.read_readiness(client, headers, app_id)
        self.assertEqual(result["prioritized_findings"][1]["priority_points"], 360)
        self.assertEqual(result["prioritized_findings"][2], signature)

    def test_history_only_compares_matching_formula_and_exact_coverage(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        self.activate_critical_catalog(client, headers)
        healthy_use = algorithm_observation(1) | {"operation": "digest"}
        critical_use = algorithm_observation(2) | {
            "algorithm_id": "md5",
            "purpose": "signature",
            "operation": "sign",
        }
        healthy_scan = self.publish(self.alpha, self.alpha_grant, [healthy_use])
        critical_scan = self.publish(self.alpha, self.alpha_grant, [critical_use])
        expanded_scan = self.publish(
            self.alpha, self.alpha_grant, [healthy_use, critical_use]
        )
        partial_scan = self.publish(
            self.alpha, self.alpha_grant, [critical_use], status="partial"
        )
        healthy_payload = self.scan_payload(client, headers, healthy_scan)
        expanded_payload = self.scan_payload(client, headers, expanded_scan)
        healthy = self.create(client, headers, healthy_payload)
        critical = self.create(
            client, headers, self.scan_payload(client, headers, critical_scan)
        )
        expanded = self.create(client, headers, expanded_payload)
        with patch("app.risk.readiness.FORMULA_VERSION", "2.0.0"):
            revised = self.create(client, headers, expanded_payload)
        partial = self.create(
            client, headers, self.scan_payload(client, headers, partial_scan)
        )

        app_id = healthy_payload["application_id"]
        url = f"/api/v1/applications/{app_id}/readiness/history"
        response = client.get(url, headers=headers, params={"limit": 2})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        page = response.json()
        self.assertEqual(
            [entry["assessment_id"] for entry in page["items"]],
            [partial["id"], revised["id"]],
        )
        insufficient, formula_changed = page["items"]
        self.assertIsNone(insufficient["measurement"]["score_basis_points"])
        self.assertEqual(insufficient["critical_finding_count"], 1)
        self.assertIn("insufficient_evidence", insufficient["comparison"]["reasons"])
        self.assertIsNone(insufficient["comparison"]["delta_basis_points"])
        self.assertEqual(formula_changed["measurement"]["formula_version"], "2.0.0")
        self.assertEqual(
            formula_changed["comparison"],
            {
                "previous_assessment_id": expanded["id"],
                "status": "incompatible",
                "reasons": ["formula_changed"],
                "delta_basis_points": None,
            },
        )
        response = client.get(
            url, headers=headers, params={"cursor": page["next_cursor"]}
        )
        self.assertEqual(response.status_code, 200, response.text)
        entries = response.json()["items"]
        self.assertEqual(
            [entry["assessment_id"] for entry in entries],
            [expanded["id"], critical["id"], healthy["id"]],
        )
        self.assertEqual(
            entries[0]["measurement"]["weighted_coverage_basis_points"], 7000
        )
        self.assertEqual(entries[0]["comparison"]["reasons"], ["coverage_changed"])
        self.assertIsNone(entries[0]["comparison"]["delta_basis_points"])
        self.assertEqual(
            entries[1]["comparison"],
            {
                "previous_assessment_id": healthy["id"],
                "status": "comparable",
                "reasons": [],
                "delta_basis_points": -3500,
            },
        )
        self.assertEqual(entries[1]["critical_finding_count"], 1)
        self.assertIsNone(entries[2]["comparison"])
        self.assertEqual(beta.get(url, headers=beta_headers).status_code, 404)

        other_payload = self.scan_payload(
            client, headers, self.publish(self.alpha, self.other_grant, [])
        )
        other_url = (
            f"/api/v1/applications/{other_payload['application_id']}/readiness/history"
        )
        self.assertEqual(client.get(other_url, headers=headers).json()["items"], [])
        foreign_cursor = client.get(
            other_url, headers=headers, params={"cursor": page["next_cursor"]}
        )
        self.assertEqual(
            (foreign_cursor.status_code, foreign_cursor.json()["code"]),
            (422, "invalid_cursor"),
        )

        previous = self.create(client, headers, expanded_payload)
        changed_registry = self.publish(
            self.alpha,
            self.alpha_grant,
            [healthy_use, critical_use],
            registry_digest="sha256:" + "e" * 64,
        )
        self.create(
            client, headers, self.scan_payload(client, headers, changed_registry)
        )
        response = client.get(url, headers=headers, params={"limit": 2})
        self.assertEqual(response.status_code, 200, response.text)
        changed, unchanged = response.json()["items"]
        self.assertEqual(unchanged["assessment_id"], previous["id"])
        self.assertEqual(
            changed["measurement"]["coverage"], unchanged["measurement"]["coverage"]
        )
        self.assertEqual(changed["comparison"]["reasons"], ["coverage_changed"])
        self.assertIsNone(changed["comparison"]["delta_basis_points"])

    def test_history_pins_measurement_and_keeps_legacy_critical_counts(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate_critical_catalog(client, headers)
        payload = self.scan_payload(client, headers, self.publish_inventory())
        legacy = self.create(client, headers, payload)
        current = self.create(client, headers, payload)
        # Simulate a B14 assessment created before migration 0016.
        with self.owner.transaction() as session:
            session.execute(
                text(
                    "UPDATE quantumguard.risk_assessments SET readiness_measurement = NULL WHERE id = :id"
                ),
                {"id": legacy["id"]},
            )
        app_id = payload["application_id"]
        url = f"/api/v1/applications/{app_id}/readiness/history"
        response = client.get(url, headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        recorded, historical = response.json()["items"]
        self.assertEqual(recorded["assessment_id"], current["id"])
        self.assertEqual(recorded["measurement"]["score_basis_points"], 3500)
        self.assertEqual(recorded["comparison"]["reasons"], ["measurement_unavailable"])
        self.assertIsNone(recorded["comparison"]["delta_basis_points"])
        self.assertEqual(historical["critical_finding_count"], 1)
        self.assertIsNone(historical["measurement"])

        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_runs SET evidence_expires_at = now() - interval '1 second'
                WHERE organization_id = :org AND scan_id = :scan
            """),
                {"org": self.alpha.organization_id, "scan": payload["scan_id"]},
            )
        self.assertEqual(
            self.read_readiness(client, headers, app_id)["inventory_state"], "expired"
        )
        self.assertEqual(client.get(url, headers=headers).json(), response.json())

        self.assertEqual(
            client.post(
                f"/api/v1/authorizations/{self.alpha_grant}/revoke", headers=headers
            ).status_code,
            200,
        )
        self.assertIsNone(
            self.read_readiness(client, headers, app_id)["score_basis_points"]
        )
        self.assertEqual(client.get(url, headers=headers).json(), response.json())
        with self.assertRaises(DBAPIError), self.runtime.transaction() as session:
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(
                text(
                    "UPDATE quantumguard.risk_assessments SET readiness_measurement = NULL"
                )
            )

    def test_latest_assessment_uses_a_real_denominator_and_keeps_fixture_tls_separate(
        self,
    ) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate_critical_catalog(client, headers)
        healthy = self.publish(
            self.alpha,
            self.alpha_grant,
            [algorithm_observation(5) | {"operation": "digest"}],
        )
        payload = self.scan_payload(client, headers, healthy)
        self.create(client, headers, payload)
        first = self.read_readiness(client, headers, payload["application_id"])
        self.assertEqual(
            (first["score_basis_points"], first["weighted_coverage_basis_points"]),
            (7000, 7000),
        )
        self.assertEqual(
            first["dimensions"]["algorithm_readiness"]["credit_numerator"], 100
        )

        grant = self.endpoint_grant(
            client,
            headers,
            self.alpha,
            application_id=UUID(str(payload["application_id"])),
        )
        job = self.enqueue(client, headers, grant)
        self.assertTrue(self.run_job(job, self.fixture_result))
        latest_scan = self.publish_inventory()
        latest_payload = self.scan_payload(client, headers, latest_scan) | {
            "tls_scan_ids": [str(job)]
        }
        assessment = self.create(client, headers, latest_payload)
        result = self.read_readiness(client, headers, payload["application_id"])
        self.assertEqual(result["assessment"]["id"], assessment["id"])
        self.assertEqual(
            result["assessment"]["input_digest"], assessment["input_digest"]
        )
        self.assertEqual(
            result["assessment"]["catalog_digest"], assessment["policy"]["digest"]
        )
        self.assertEqual(
            (result["score_basis_points"], result["weighted_coverage_basis_points"]),
            (3500, 7000),
        )
        self.assertEqual(result["tls_fixture_endpoints"], 1)
        self.assertEqual(
            result["dimensions"]["tls"]["evidence"],
            {"passed": 0, "failed": 0, "unknown": 1},
        )
        self.assertEqual(
            result["critical_finding_ids"],
            self.critical_ids(client, headers, assessment["id"]),
        )

        revoke = client.post(
            f"/api/v1/authorizations/{grant['authorization_id']}/revoke",
            headers=headers,
        )
        self.assertEqual(revoke.status_code, 200, revoke.text)
        revised = self.read_readiness(client, headers, payload["application_id"])
        self.assertEqual(revised["tls_fixture_endpoints"], 0)
        self.assertEqual(revised["score_basis_points"], result["score_basis_points"])

        repository = client.post(
            f"/api/v1/applications/{payload['application_id']}/repositories",
            headers=headers,
            json={"name": "Second repository"},
        )
        self.assertEqual(repository.status_code, 201, repository.text)
        incomplete = self.read_readiness(client, headers, payload["application_id"])
        self.assertEqual(incomplete["inventory_state"], "scope_incomplete")
        self.assertIsNone(incomplete["score_basis_points"])
        self.assertEqual(
            incomplete["critical_finding_ids"], result["critical_finding_ids"]
        )

    def test_expired_or_revoked_inventory_no_longer_grants_coverage(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate_critical_catalog(client, headers)
        scan = self.publish_inventory()
        payload = self.scan_payload(client, headers, scan)
        assessment = self.create(client, headers, payload)
        critical_ids = self.critical_ids(client, headers, assessment["id"])
        self.assertEqual(len(critical_ids), 1)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_runs SET evidence_expires_at = now() - interval '1 second'
                WHERE organization_id = :org AND scan_id = :scan
            """),
                {"org": self.alpha.organization_id, "scan": payload["scan_id"]},
            )
        expired = self.read_readiness(client, headers, payload["application_id"])
        self.assertEqual(expired["inventory_state"], "expired")
        self.assertIsNone(expired["score_basis_points"])
        self.assertEqual(expired["critical_finding_ids"], critical_ids)
        self.assertEqual(
            client.get(f"{scan}/evidence", headers=headers).status_code, 410
        )

        new_scan = self.publish_inventory()
        assessment = self.create(
            client, headers, self.scan_payload(client, headers, new_scan)
        )
        revoked = client.post(
            f"/api/v1/authorizations/{self.alpha_grant}/revoke", headers=headers
        )
        self.assertEqual(revoked.status_code, 200, revoked.text)
        result = self.read_readiness(client, headers, payload["application_id"])
        self.assertEqual(result["inventory_state"], "unavailable")
        self.assertIsNone(result["score_basis_points"])
        self.assertEqual(
            result["critical_finding_ids"],
            self.critical_ids(client, headers, assessment["id"]),
        )

    def test_portfolio_uses_compatible_latest_scores_and_keeps_critical_counts(
        self,
    ) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        self.activate_critical_catalog(client, headers)
        self.activate(beta, beta_headers)
        url = "/api/v1/readiness/portfolio"

        critical_payload = self.scan_payload(client, headers, self.publish_inventory())
        self.create(client, headers, critical_payload)
        incomplete = client.get(url, headers=headers)
        self.assertEqual(incomplete.status_code, 200, incomplete.text)
        self.assertEqual(incomplete.headers["cache-control"], "private, no-store")
        self.assertEqual(
            incomplete.json(),
            {
                "aggregation_version": "1.0.0",
                "formula_version": "1.0.0",
                "eligible_applications": 2,
                "measured_applications": 1,
                "scored_applications": 1,
                "critical_finding_count": 1,
                "applications_with_critical_findings": 1,
                "score_basis_points": None,
                "insufficient_reason": "missing_scores",
            },
        )

        observation = algorithm_observation(5) | {"operation": "digest"}
        beta_scan = self.publish(self.beta, self.beta_grant, [observation])
        self.create(
            beta, beta_headers, self.scan_payload(beta, beta_headers, beta_scan)
        )
        isolated = beta.get(url, headers=beta_headers).json()
        self.assertEqual(isolated["eligible_applications"], 1)
        self.assertEqual(isolated["critical_finding_count"], 0)
        self.assertEqual(isolated["score_basis_points"], 7000)

        healthy_scan = self.publish(self.alpha, self.other_grant, [observation])
        healthy_payload = self.scan_payload(client, headers, healthy_scan)
        self.create(client, headers, healthy_payload)
        complete = client.get(url, headers=headers).json()
        self.assertEqual(complete["score_basis_points"], 5250)
        self.assertEqual(complete["scored_applications"], 2)
        self.assertEqual(complete["critical_finding_count"], 1)

        with patch("app.risk.readiness.FORMULA_VERSION", "2.0.0"):
            self.create(client, headers, healthy_payload)
        formula_mismatch = client.get(url, headers=headers).json()
        self.assertIsNone(formula_mismatch["score_basis_points"])
        self.assertEqual(
            formula_mismatch["insufficient_reason"], "incompatible_formula"
        )
        self.assertEqual(formula_mismatch["critical_finding_count"], 1)

        self.activate(client, headers)
        self.create(client, headers, healthy_payload)
        policy_mismatch = client.get(url, headers=headers).json()
        self.assertIsNone(policy_mismatch["score_basis_points"])
        self.assertEqual(
            policy_mismatch["insufficient_reason"], "incompatible_risk_policy"
        )
        self.assertEqual(policy_mismatch["critical_finding_count"], 1)
