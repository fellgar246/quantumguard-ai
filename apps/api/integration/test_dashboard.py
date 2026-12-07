from sqlalchemy import text

from integration.test_risk_assessments import RiskAssessmentTestCase
from integration.test_scan_evidence import algorithm_observation
from integration.test_scan_jobs import ANALYST_EMAIL

DASHBOARD = "/api/v1/dashboard"
PORTFOLIO = "/api/v1/readiness/portfolio"


class DashboardTests(RiskAssessmentTestCase):
    def test_active_workspace_controls_portfolio_rows_and_application_history(
        self,
    ) -> None:
        alpha, alpha_headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        self.activate_critical_catalog(alpha, alpha_headers)
        self.activate(beta, beta_headers)
        alpha_payload = self.scan_payload(
            alpha, alpha_headers, self.publish_inventory()
        )
        other_payload = self.scan_payload(
            alpha, alpha_headers, self.publish(self.alpha, self.other_grant, [])
        )
        beta_scan = self.publish(
            self.beta,
            self.beta_grant,
            [algorithm_observation(1) | {"operation": "digest"}],
        )
        beta_payload = self.scan_payload(beta, beta_headers, beta_scan)
        alpha_assessment = self.create(alpha, alpha_headers, alpha_payload)
        beta_assessment = self.create(beta, beta_headers, beta_payload)
        alpha_app = str(alpha_payload["application_id"])
        other_app = str(other_payload["application_id"])
        beta_app = str(beta_payload["application_id"])

        first = alpha.get(DASHBOARD, params={"limit": 1}, headers=alpha_headers)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.headers["cache-control"], "private, no-store")
        self.assertIn("x-correlation-id", first.headers)
        view = first.json()
        self.assertEqual(view["scope"], "workspace")
        self.assertEqual(
            view["portfolio"], alpha.get(PORTFOLIO, headers=alpha_headers).json()
        )
        self.assertEqual(view["portfolio"]["eligible_applications"], 2)
        self.assertEqual(view["portfolio"]["measured_applications"], 1)
        self.assertEqual(view["portfolio"]["scored_applications"], 1)
        self.assertIsNone(view["portfolio"]["score_basis_points"])
        self.assertEqual(view["portfolio"]["critical_finding_count"], 1)
        cursor = view["applications"]["next_cursor"]
        self.assertIsNotNone(cursor)
        second = alpha.get(DASHBOARD, params={"cursor": cursor}, headers=alpha_headers)
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(second.json()["portfolio"], view["portfolio"])
        rows = view["applications"]["items"] + second.json()["applications"]["items"]
        self.assertEqual(
            [row["application_id"] for row in rows], sorted([alpha_app, other_app])
        )
        by_id = {row["application_id"]: row for row in rows}
        self.assertEqual(
            by_id[alpha_app]["latest_assessment_id"], alpha_assessment["id"]
        )
        self.assertEqual(by_id[alpha_app]["critical_finding_count"], 1)
        self.assertIsNone(by_id[other_app]["measurement"])

        foreign = beta.get(
            DASHBOARD, params={"application_id": alpha_app}, headers=beta_headers
        )
        self.assertEqual(
            (foreign.status_code, foreign.json()["code"]), (404, "not_found")
        )
        self.assertNotIn(alpha_assessment["id"], foreign.text)
        self.assertEqual(
            beta.get(
                DASHBOARD, params={"cursor": cursor}, headers=beta_headers
            ).status_code,
            422,
        )
        forged = alpha.get(
            DASHBOARD,
            headers=alpha_headers | {"x-qg-workspace": str(self.beta.organization_id)},
        )
        self.assertEqual(
            (forged.status_code, forged.json()["code"]), (409, "workspace_changed")
        )
        self.assertEqual(
            alpha.get(
                DASHBOARD,
                params={"organization_id": str(self.beta.organization_id)},
                headers=alpha_headers,
            ).status_code,
            422,
        )

        isolated = beta.get(
            DASHBOARD, params={"application_id": beta_app}, headers=beta_headers
        )
        self.assertEqual(isolated.status_code, 200, isolated.text)
        details = isolated.json()
        self.assertEqual(details["portfolio"]["eligible_applications"], 1)
        self.assertEqual(details["portfolio"]["score_basis_points"], 7000)
        self.assertEqual(details["portfolio"]["critical_finding_count"], 0)
        self.assertEqual(
            [row["assessment_id"] for row in details["history"]["items"]],
            [beta_assessment["id"]],
        )
        self.assertNotIn(alpha_app, isolated.text)
        self.assertNotIn(alpha_assessment["id"], isolated.text)

        switched = alpha.post(
            "/api/v1/auth/workspace",
            json={"organization_id": str(self.beta.organization_id)},
            headers=alpha_headers,
        )
        self.assertEqual(switched.status_code, 200, switched.text)
        current_headers = alpha_headers | {
            "x-qg-workspace": str(self.beta.organization_id)
        }
        after_switch = alpha.get(
            DASHBOARD, params={"application_id": beta_app}, headers=current_headers
        )
        self.assertEqual(after_switch.status_code, 200, after_switch.text)
        self.assertEqual(after_switch.json(), details)
        stale_cursor = alpha.get(
            DASHBOARD, params={"cursor": cursor}, headers=current_headers
        )
        self.assertEqual(
            (stale_cursor.status_code, stale_cursor.json()["code"]),
            (422, "invalid_cursor"),
        )

    def test_dashboard_preserves_critical_counts_and_b15_comparison_gaps(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        self.activate_critical_catalog(client, headers)
        healthy = algorithm_observation(1) | {"operation": "digest"}
        critical = algorithm_observation(2) | {
            "algorithm_id": "md5",
            "purpose": "signature",
            "operation": "sign",
        }
        healthy_scan = self.publish(self.alpha, self.alpha_grant, [healthy])
        risky_scan = self.publish(self.alpha, self.alpha_grant, [critical])
        partial_scan = self.publish(
            self.alpha, self.alpha_grant, [critical], status="partial"
        )
        healthy_payload = self.scan_payload(client, headers, healthy_scan)
        earlier = self.create(client, headers, healthy_payload)
        scored = self.create(
            client, headers, self.scan_payload(client, headers, risky_scan)
        )
        partial = self.create(
            client, headers, self.scan_payload(client, headers, partial_scan)
        )
        app_id = str(healthy_payload["application_id"])
        response = client.get(
            DASHBOARD, params={"application_id": app_id, "limit": 1}, headers=headers
        )
        self.assertEqual(response.status_code, 200, response.text)
        view = response.json()
        self.assertEqual(view["scope"], "application")
        self.assertEqual(view["application"]["application_id"], app_id)
        self.assertEqual(view["application"]["latest_assessment_id"], partial["id"])
        self.assertEqual(view["application"]["critical_finding_count"], 1)
        self.assertEqual(view["portfolio"]["critical_finding_count"], 1)
        self.assertIsNone(view["portfolio"]["score_basis_points"])
        top = view["history"]["items"][0]
        self.assertEqual(top["measurement"], view["application"]["measurement"])
        self.assertIsNone(top["measurement"]["score_basis_points"])
        self.assertEqual(
            top["measurement"]["coverage"]["inventory"]["eligible_units"], 0
        )
        self.assertEqual(top["critical_finding_count"], 1)
        self.assertEqual(top["comparison"]["status"], "incompatible")
        self.assertIn("insufficient_evidence", top["comparison"]["reasons"])
        self.assertIsNone(top["comparison"]["delta_basis_points"])

        cursor = view["history"]["next_cursor"]
        self.assertIsNotNone(cursor)
        second = client.get(
            DASHBOARD,
            params={"application_id": app_id, "limit": 1, "cursor": cursor},
            headers=headers,
        )
        self.assertEqual(second.status_code, 200, second.text)
        history = second.json()["history"]
        item = history["items"][0]
        self.assertEqual(item["assessment_id"], scored["id"])
        measurement = item["measurement"]
        self.assertEqual(measurement["formula_version"], "1.0.0")
        self.assertEqual(measurement["score_basis_points"], 3500)
        self.assertEqual(measurement["weighted_coverage_basis_points"], 7000)
        self.assertEqual(
            measurement["coverage"]["inventory"],
            {
                "weight": 25,
                "covered_units": 1,
                "eligible_units": 1,
                "not_applicable_reason": None,
            },
        )
        self.assertEqual(
            item["comparison"],
            {
                "previous_assessment_id": earlier["id"],
                "status": "comparable",
                "reasons": [],
                "delta_basis_points": -3500,
            },
        )
        standalone = client.get(
            f"/api/v1/applications/{app_id}/readiness/history",
            params={"limit": 1, "cursor": cursor},
            headers=headers,
        )
        self.assertEqual(standalone.status_code, 200, standalone.text)
        self.assertEqual(standalone.json(), history)
        self.assertEqual(
            client.get(
                DASHBOARD, params={"cursor": cursor}, headers=headers
            ).status_code,
            422,
        )

    def test_dashboard_read_requires_an_active_workspace_and_b15_role(self) -> None:
        client, headers = self.signed_in(ANALYST_EMAIL)
        self.assertEqual(client.get(DASHBOARD, headers=headers).status_code, 200)
        self.assertEqual(client.get(DASHBOARD).status_code, 409)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.memberships SET role = 'viewer'
                WHERE organization_id = :org AND user_id = :user
            """),
                {"org": self.alpha.organization_id, "user": self.analyst.user_id},
            )
        denied = client.get(DASHBOARD, headers=headers)
        self.assertEqual(
            (denied.status_code, denied.json()["code"]), (403, "role_denied")
        )
        client.cookies.clear()
        anonymous = client.get(DASHBOARD, headers=headers)
        self.assertEqual(
            (anonymous.status_code, anonymous.json()["code"]), (401, "session_required")
        )
