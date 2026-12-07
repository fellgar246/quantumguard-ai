"""Measure authenticated console API latency on a disposable inventory."""

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import partial
from hashlib import sha256
from math import ceil
from pathlib import Path
from secrets import token_urlsafe
from socket import socket
from statistics import median
from threading import Thread
from time import monotonic, perf_counter, sleep
from typing import Any
from uuid import UUID

from httpx2 import Client, ConnectError, Response
from pydantic import SecretStr
from sqlalchemy import text
from uvicorn import Config, Server

from app.database import Database
from app.main import create_app
from app.provision import configure_login, create_organization, create_user
from app.risk.catalog import load_catalog
from app.risk.policy_store import register_catalog
from app.scan_worker import ScanWorker
from app.scanner_contract import DiscoveryEvidence, ScannerReportV13
from app.settings import Settings
from integration.browser_scan_fixtures import create_fixture_application, publish_scan
from integration.cbom_console_fixture import report_for
from integration.test_scan_evidence import algorithm_observation

APPLICATIONS = 100
ASSETS_PER_APPLICATION = 100
WARMUPS = 5
SAMPLES = 60
TARGET_MS = 500
EMAIL = "benchmark@console.example"
API = "/api/v1"


def digest(value: str) -> str:
    return "sha256:" + sha256(value.encode()).hexdigest()


def inventory(number: int) -> ScannerReportV13:
    report = report_for(digest(f"snapshot-{number}"), partial=False, expanded=False)
    observations = [
        DiscoveryEvidence.model_validate(
            algorithm_observation(line)
            | {
                "asset_type": "library",
                "asset_id": digest(f"npm:qg-fixture-{number}-{line}"),
                "algorithm_id": None,
                "library_id": f"npm:qg-fixture-{number}-{line}",
                "evidence_hash": digest(f"observation-{number}-{line}"),
                "operation": "unknown",
                "purpose": "unknown",
                "language": "npm_manifest",
                "path": f"source/{'a' * 64}.json",
                "detection_method": "manifest",
                "usage_level": "declared_dependency",
                "rule_id": "DISC-NPM-MANIFEST",
            }
        )
        for line in range(1, ASSETS_PER_APPLICATION + 1)
    ]
    coverage = [
        row.model_copy(update={"files_eligible": 2, "files_analyzed": 2})
        if row.language == "npm_manifest"
        else row.model_copy(update={"files_eligible": 0, "files_analyzed": 0})
        for row in report.language_coverage
    ]
    return report.model_copy(
        update={"evidence": observations, "language_coverage": coverage}
    )


@contextmanager
def local_http(settings: Settings) -> Iterator[Client]:
    with socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        server = Server(
            Config(
                create_app(settings.model_copy(update={"browser_origin": origin})),
                log_level="warning",
                access_log=False,
                proxy_headers=False,
            )
        )
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            with Client(
                base_url=origin, headers={"Origin": origin}, trust_env=False, timeout=10
            ) as client:
                deadline = monotonic() + 10
                while True:
                    try:
                        client.get("/health/live").raise_for_status()
                        break
                    except ConnectError:
                        if monotonic() >= deadline or not thread.is_alive():
                            raise
                        sleep(0.05)
                yield client
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            if thread.is_alive():
                raise RuntimeError("The benchmark API did not stop.")


def request(client: Client, method: str, path: str, **options: Any) -> dict[str, Any]:
    response: Response = client.request(method, f"{API}{path}", **options)
    response.raise_for_status()
    result: dict[str, Any] = response.json()
    return result


def select_workspace(client: Client, state: dict[str, Any], workspace: UUID) -> None:
    def session_headers(session: dict[str, Any]) -> None:
        client.headers.update(
            {
                "X-QG-Workspace": session["active"]["organization_id"],
                "X-QG-CSRF": session["csrf_token"],
            }
        )

    session_headers(state)
    if state["active"]["organization_id"] != str(workspace):
        session_headers(
            request(
                client,
                "POST",
                "/auth/workspace",
                json={"organization_id": str(workspace)},
            )
        )


def measure(operation: Callable[[int], Callable[[], object]]) -> dict[str, float | int]:
    durations = []
    for index in range(WARMUPS + SAMPLES):
        call = operation(index)
        start = perf_counter()
        call()
        if index >= WARMUPS:
            durations.append((perf_counter() - start) * 1000)
    return {
        "samples": len(durations),
        "median_ms": round(median(durations), 3),
        "p95_ms": round(sorted(durations)[ceil(len(durations) * 0.95) - 1], 3),
        "max_ms": round(max(durations), 3),
    }


def run_workload(
    client: Client,
    app: UUID,
    scan: UUID,
    assessment: UUID,
) -> dict[str, dict[str, float | int]]:
    app_path = f"/applications/{app}"
    inventory_path = f"{app_path}/inventory?scan_id={scan}"
    assets = request(client, "GET", f"{inventory_path}&limit=100")["items"]
    if len(assets) != ASSETS_PER_APPLICATION or any(
        item["usage_count"] != 1 for item in assets
    ):
        raise RuntimeError("The benchmark inventory does not match the workload.")
    coverage = request(client, "GET", "/dashboard")["portfolio"]
    if (coverage["eligible_applications"], coverage["measured_applications"]) != (
        APPLICATIONS,
        APPLICATIONS,
    ):
        raise RuntimeError("The benchmark portfolio does not match the workload.")

    assessment_path = f"/assessments/{assessment}"
    findings_path = f"{assessment_path}/findings"
    findings = request(client, "GET", f"{findings_path}?disposition=needs_review")[
        "items"
    ]
    if len(findings) != 25 or any(row["rule_id"] != "PQC-008" for row in findings):
        raise RuntimeError("The benchmark findings do not match the workload.")
    reads = {
        "list_applications": "/applications",
        "read_application": app_path,
        "read_workspace_dashboard": "/dashboard",
        "read_application_dashboard": f"/dashboard?application_id={app}",
        "list_inventory": inventory_path,
        "read_asset_evidence": f"/scans/{scan}/evidence?asset_id={assets[0]['asset_id']}",
        "read_application_readiness": f"{app_path}/readiness",
        "read_assessment": assessment_path,
        "list_findings": f"{findings_path}?disposition=needs_review",
        "read_finding": f"{findings_path}/{findings[0]['id']}",
    }
    def prepare_read(path: str, _index: int) -> Callable[[], object]:
        return partial(request, client, "GET", path)

    results = {name: measure(partial(prepare_read, path)) for name, path in reads.items()}
    results["update_application"] = measure(
        lambda index: (
            lambda: request(
                client,
                "PATCH",
                app_path,
                json={"environment": f"lab-{index % 2}"},
            )
        )
    )

    endpoint = request(
        client,
        "POST",
        f"{app_path}/endpoints",
        json={"host": "benchmark.test", "port": 443},
    )
    expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()

    def prepare_revocation(_index: int) -> Callable[[], object]:
        grant = request(
            client,
            "POST",
            "/authorizations",
            json={
                "application_id": str(app),
                "scope": {"kind": "endpoint", "endpoint_id": endpoint["id"]},
                "expires_at": expires,
            },
        )
        return lambda: request(client, "POST", f"/authorizations/{grant['id']}/revoke")

    results["revoke_authorization"] = measure(prepare_revocation)
    results["create_application"] = measure(
        lambda index: (
            lambda: request(
                client,
                "POST",
                "/applications",
                json={
                    "name": f"Benchmark registration {index}",
                    "owner": "Fixture team",
                    "environment": "lab",
                    "criticality": "medium",
                    "sensitivity": "internal",
                    "confidentiality_until": "2035-01-01",
                },
            )
        )
    )
    return results


def main() -> None:
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        raise SystemExit("The dashboard benchmark requires disposable PostgreSQL.")
    runtime_password, worker_password, password = (token_urlsafe(32) for _ in range(3))
    configure_login(settings, "quantumguard_api", runtime_password)
    configure_login(settings, "quantumguard_scan_worker", worker_password)
    runtime_settings = settings.model_copy(
        update={
            "db_user": "quantumguard_api",
            "db_password": SecretStr(runtime_password),
        }
    )
    owner = Database(settings)
    runtime = Database(runtime_settings)
    worker_db = Database(
        settings.model_copy(
            update={
                "db_user": "quantumguard_scan_worker",
                "db_password": SecretStr(worker_password),
            }
        )
    )
    try:
        with owner.transaction() as session:
            database_version = session.execute(text("SHOW server_version")).scalar_one()
            user = create_user(session, EMAIL, password)
            organization = create_organization(session, "Benchmark workspace", user)
            foreign = create_organization(session, "Benchmark isolation", user)
            foreign_app = create_fixture_application(
                session, user, foreign, "Foreign benchmark app"
            )
            scopes = [
                create_fixture_application(
                    session, user, organization, f"Benchmark app {index:03}"
                )
                for index in range(APPLICATIONS)
            ]
        catalog = load_catalog(Path("/risk-rules/catalog.v1.yaml"))
        catalog_digest = register_catalog(owner, catalog)
        assessments: list[tuple[UUID, UUID]] = []
        with local_http(runtime_settings) as client:
            state = request(
                client,
                "POST",
                "/auth/login",
                headers={"X-QG-Login": "1"},
                json={
                    "email": EMAIL,
                    "password": password,
                },
            )
            select_workspace(client, state, organization)
            request(
                client,
                "POST",
                "/risk-catalog/activations",
                json={"version": catalog.version, "digest": catalog_digest},
            )
            worker = ScanWorker(worker_db, organization)
            for index, scope in enumerate(scopes):
                scan = publish_scan(owner, runtime, worker, scope, inventory(index))
                result = request(
                    client,
                    "POST",
                    "/assessments",
                    json={"application_id": str(scope.app), "scan_id": str(scan)},
                )
                if result["finding_count"] != ASSETS_PER_APPLICATION:
                    raise RuntimeError(
                        "Unexpected finding count in the benchmark baseline."
                    )
                assessments.append((scan, UUID(result["id"])))
            with owner.transaction() as session:
                count = session.execute(
                    text("""
                    SELECT count(DISTINCT asset_id) FROM quantumguard.scan_evidence
                    WHERE organization_id = :organization
                    """),
                    {"organization": organization},
                ).scalar_one()
            if count != APPLICATIONS * ASSETS_PER_APPLICATION:
                raise RuntimeError(
                    "The persisted asset count does not match the workload."
                )

            if (
                client.get(
                    f"{API}/dashboard?application_id={foreign_app.app}"
                ).status_code
                != 404
            ):
                raise RuntimeError("The dashboard exposed a foreign application.")
            scan_id, assessment_id = assessments[0]
            results = run_workload(client, scopes[0].app, scan_id, assessment_id)
        print(
            json.dumps(
                {
                    "postgresql": database_version,
                    "applications": APPLICATIONS,
                    "assets": count,
                    "findings": APPLICATIONS * ASSETS_PER_APPLICATION,
                    "warmups_per_operation": WARMUPS,
                    "target_p95_ms": TARGET_MS,
                    "operations": results,
                },
                indent=2,
            )
        )
        if any(result["p95_ms"] >= TARGET_MS for result in results.values()):
            raise SystemExit("A measured operation missed the local latency target.")
    finally:
        owner.engine.dispose()
        runtime.engine.dispose()
        worker_db.engine.dispose()


if __name__ == "__main__":
    main()
