"""Seed scoped inventory and evidence for the disposable console browser test."""

import json
import os
from hashlib import sha256

from pydantic import SecretStr

from app.database import Database
from app.provision import create_user
from app.scan_worker import ScanWorker
from app.scanner_contract import DiscoveryEvidence, ScannerReportV13
from app.settings import Settings
from integration.browser_scan_fixtures import create_scope, publish_scan
from integration.cbom_console_fixture import report_for
from integration.test_scan_evidence import algorithm_observation

EMAIL = "inventory@console.example"
LIBRARY_ID = "sha256:" + "0" * 63 + "1"
ALGORITHM_ID = "sha256:" + "0" * 63 + "2"


def inventory_report(
    label: str, algorithm: str, *, expanded: bool = False
) -> ScannerReportV13:
    snapshot = "sha256:" + sha256(label.encode()).hexdigest()
    report = report_for(snapshot, partial=expanded, expanded=expanded)
    observed = DiscoveryEvidence.model_validate(
        algorithm_observation(101)
        | {"asset_id": ALGORITHM_ID, "algorithm_id": algorithm, "operation": "digest"}
    )
    if not expanded:
        return report.model_copy(update={"evidence": [observed]})

    declared = DiscoveryEvidence.model_validate(
        algorithm_observation(100)
        | {
            "asset_type": "library",
            "asset_id": LIBRARY_ID,
            "algorithm_id": None,
            "library_id": "npm:@noble/hashes",
            "purpose": "unknown",
            "operation": "unknown",
            "detection_method": "manifest",
            "usage_level": "declared_dependency",
            "language": "npm_manifest",
            "path": "source/" + "c" * 64 + ".json",
            "rule_id": "DISC-NPM-FIXTURE",
        }
    )
    imported = DiscoveryEvidence.model_validate(
        algorithm_observation(102, "b")
        | {
            "asset_id": ALGORITHM_ID,
            "algorithm_id": algorithm,
            "usage_level": "imported",
            "operation": "import",
        }
    )
    other_assets = [item for item in report.evidence if item.algorithm_id != algorithm]
    return report.model_copy(
        update={"evidence": [declared, observed, imported, *other_assets]}
    )


def main() -> None:
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        raise SystemExit("The inventory fixture requires disposable PostgreSQL.")
    owner = Database(settings)
    runtime = Database(
        settings.model_copy(
            update={
                "db_user": "quantumguard_api",
                "db_password": SecretStr(os.environ["QG_RUNTIME_DB_PASSWORD"]),
            }
        )
    )
    worker_db = Database(
        settings.model_copy(
            update={
                "db_user": "quantumguard_scan_worker",
                "db_password": SecretStr(os.environ["QG_SCAN_WORKER_DB_PASSWORD"]),
            }
        )
    )
    try:
        with owner.transaction() as session:
            user = create_user(session, EMAIL, os.environ["QG_SCAN_CONSOLE_PASSWORD"])
        alpha = create_scope(
            owner, user, "Inventory Alpha", "Alpha cryptographic assets"
        )
        beta = create_scope(owner, user, "Inventory Beta", "Beta cryptographic assets")
        alpha_worker = ScanWorker(worker_db, alpha.org)
        beta_worker = ScanWorker(worker_db, beta.org)
        completed = publish_scan(
            owner,
            runtime,
            alpha_worker,
            alpha,
            inventory_report("alpha completed", "sha-512"),
        )
        partial = publish_scan(
            owner,
            runtime,
            alpha_worker,
            alpha,
            inventory_report("alpha partial", "sha-256", expanded=True),
        )
        beta_scan = publish_scan(
            owner,
            runtime,
            beta_worker,
            beta,
            inventory_report("beta completed", "sha-1"),
        )
        print(
            json.dumps(
                {
                    "alpha_application": str(alpha.app),
                    "alpha_completed": str(completed),
                    "alpha_partial": str(partial),
                    "beta_application": str(beta.app),
                    "beta_scan": str(beta_scan),
                    "alpha_asset": LIBRARY_ID,
                }
            )
        )
    finally:
        owner.engine.dispose()
        runtime.engine.dispose()
        worker_db.engine.dispose()


if __name__ == "__main__":
    main()
