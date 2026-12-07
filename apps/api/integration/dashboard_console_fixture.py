"""Create two authorized readiness workspaces for the disposable browser suite."""

import json
import os
from hashlib import sha256
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.database import Database
from app.main import create_app
from app.provision import create_user
from app.risk.catalog import Catalog, load_catalog
from app.risk.policy_store import register_catalog
from app.scan_worker import ScanWorker
from app.scanner_contract import DiscoveryEvidence, ScannerReportV13
from app.settings import Settings
from integration.browser_scan_fixtures import create_scope, publish_scan
from integration.cbom_console_fixture import report_for
from integration.test_scan_evidence import algorithm_observation

EMAIL = "overview@console.example"


def dashboard_report(
    sequence: int, *, critical: bool, partial: bool
) -> ScannerReportV13:
    snapshot = "sha256:" + sha256(f"dashboard fixture {sequence}".encode()).hexdigest()
    observation = algorithm_observation(1) | (
        {"algorithm_id": "md5", "purpose": "signature", "operation": "sign"}
        if critical
        else {"operation": "digest"}
    )
    report = report_for(snapshot, partial=partial, expanded=False).model_copy(
        update={"evidence": [DiscoveryEvidence.model_validate(observation)]}
    )
    return report


def seed_assessments(
    email: str,
    catalog_version: str,
    cases: list[tuple[str, str, list[ScannerReportV13]]],
) -> list[dict[str, object]]:
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        raise SystemExit("The assessment fixture requires disposable PostgreSQL.")
    owner = Database(settings)
    runtime_settings = settings.model_copy(
        update={
            "db_user": "quantumguard_api",
            "db_password": SecretStr(os.environ["QG_RUNTIME_DB_PASSWORD"]),
        }
    )
    runtime = Database(runtime_settings)
    worker_db = Database(
        settings.model_copy(
            update={
                "db_user": "quantumguard_scan_worker",
                "db_password": SecretStr(os.environ["QG_SCAN_WORKER_DB_PASSWORD"]),
            }
        )
    )
    password = os.environ["QG_SCAN_CONSOLE_PASSWORD"]

    try:
        with owner.transaction() as session:
            user = create_user(session, email, password)
        scopes = [
            (create_scope(owner, user, organization, application), reports)
            for organization, application, reports in cases
        ]
        definition = load_catalog(Path("/risk-rules/catalog.v1.yaml")).model_dump(
            mode="json"
        )
        definition["version"] = catalog_version
        rule = next(item for item in definition["rules"] if item["id"] == "CRYPTO-001")
        rule.update(version=catalog_version, base_severity="critical")
        catalog = Catalog.model_validate_json(json.dumps(definition))
        selection = {
            "version": catalog.version,
            "digest": register_catalog(owner, catalog),
        }

        origin = runtime_settings.browser_origin
        seeded: list[dict[str, object]] = []
        with TestClient(create_app(runtime_settings), base_url=origin) as client:
            login = client.post(
                "/api/v1/auth/login",
                headers={"origin": origin, "x-qg-login": "1"},
                json={"email": email, "password": password},
            )
            login.raise_for_status()
            state = login.json()
            for scope, reports in scopes:
                headers = {
                    "origin": origin,
                    "x-qg-workspace": state["active"]["organization_id"],
                    "x-qg-csrf": state["csrf_token"],
                }
                if headers["x-qg-workspace"] != str(scope.org):
                    switched = client.post(
                        "/api/v1/auth/workspace",
                        headers=headers,
                        json={"organization_id": str(scope.org)},
                    )
                    switched.raise_for_status()
                    state = switched.json()
                    headers.update(
                        {
                            "x-qg-workspace": str(scope.org),
                            "x-qg-csrf": state["csrf_token"],
                        }
                    )
                client.post(
                    "/api/v1/risk-catalog/activations", headers=headers, json=selection
                ).raise_for_status()
                worker = ScanWorker(worker_db, scope.org)
                assessments: list[dict[str, str]] = []
                for report in reports:
                    scan_id = publish_scan(owner, runtime, worker, scope, report)
                    response = client.post(
                        "/api/v1/assessments",
                        headers=headers,
                        json={
                            "application_id": str(scope.app),
                            "scan_id": str(scan_id),
                        },
                    )
                    response.raise_for_status()
                    assessments.append(
                        {"id": response.json()["id"], "scan_id": str(scan_id)}
                    )
                seeded.append(
                    {
                        "application": str(scope.app),
                        "organization": str(scope.org),
                        "assessments": assessments,
                    }
                )
        return seeded
    finally:
        owner.engine.dispose()
        runtime.engine.dispose()
        worker_db.engine.dispose()


def main() -> None:
    alpha, beta = seed_assessments(
        EMAIL,
        "1.0.16",
        [
            (
                "Overview Alpha",
                "Critical Payments",
                [
                    dashboard_report(0, critical=False, partial=False),
                    dashboard_report(1, critical=True, partial=False),
                    dashboard_report(2, critical=True, partial=True),
                ],
            ),
            (
                "Overview Beta",
                "Regional Archive",
                [dashboard_report(0, critical=False, partial=False)],
            ),
        ],
    )
    print(json.dumps({"alpha": alpha["application"], "beta": beta["application"]}))


if __name__ == "__main__":
    main()
