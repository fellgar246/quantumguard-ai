"""Disposable database and runner controls for the scan console browser test."""

import argparse
import os
from hashlib import sha256
from pathlib import Path
from time import monotonic
from unittest.mock import patch
from uuid import UUID, uuid4

from pydantic import SecretStr
from sqlalchemy import text

from app.database import Database
from app.provision import (
    configure_runtime,
    configure_scan_worker,
    create_organization,
    create_user,
    seed_demo,
)
from app.scan_dispatch import ScanDispatcher
from app.scan_dispatch import main as dispatch_main
from app.scan_runner import DockerScanRunner, RunnerError, ScanOutput, manifest_digest
from app.scan_worker import ScanWorker, SnapshotScope
from app.scanner_contract import DiscoveryWarning, ScannerReportV13
from app.settings import Settings

FIXTURE_ORG = "Scanner fixture"
FIXTURE_EMAIL = "scanner@console.example"


def seed(database: Database, digest: str) -> None:
    seed_demo(database)
    with database.transaction() as session:
        user = create_user(
            session, FIXTURE_EMAIL, os.environ["QG_SCAN_CONSOLE_PASSWORD"]
        )
        organization = create_organization(session, FIXTURE_ORG, user)
        beta = create_organization(session, "Other scanner workspace", user)
        session.execute(
            text("""INSERT INTO quantumguard.applications
                (organization_id, id, name, owner, environment, criticality, sensitivity, confidentiality_until)
                VALUES (:org, :app, 'Synthetic Go application', 'Fixture team', 'lab', 'high', 'internal', DATE '2035-01-01'),
                    (:beta, :other, 'Separate application', 'Fixture team', 'lab', 'high', 'internal', DATE '2035-01-01')
                """),
            {"org": organization, "app": uuid4(), "beta": beta, "other": uuid4()},
        )
        session.execute(
            text("""INSERT INTO quantumguard.repositories (organization_id, application_id, id, name)
                SELECT organization_id, id, :repo, 'Synthetic Go repository'
                FROM quantumguard.applications WHERE organization_id = :org
                """),
            {"org": organization, "repo": uuid4()},
        )
        session.execute(
            text("""INSERT INTO quantumguard.authorizations
                (organization_id, application_id, id, repository_id, snapshot, granted_by, granted_at, expires_at)
                SELECT organization_id, application_id, :grant, id, :snapshot, :user,
                    clock_timestamp(), clock_timestamp() + interval '1 hour'
                FROM quantumguard.repositories WHERE organization_id = :org
                """),
            {"org": organization, "grant": uuid4(), "snapshot": digest, "user": user},
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=("seed", "dispatch", "dispatch-partial", "wait-for-cancel", "expire"),
    )
    parser.add_argument("--scan", type=UUID)
    args = parser.parse_args()
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        parser.error("The console fixture requires disposable PostgreSQL.")
    database = Database(settings)
    digest = manifest_digest(
        {"main.go": sha256(Path("/fixture/main.go").read_bytes()).hexdigest()}
    )
    if args.action == "seed":
        configure_runtime(settings)
        configure_scan_worker(settings)
        seed(database, digest)
        return
    with database.transaction() as session:
        scope = SnapshotScope(
            **session.execute(
                text("""SELECT repository.organization_id, repository.application_id, repository.id AS repository_id,
                    :snapshot AS snapshot
                FROM quantumguard.repositories AS repository
                JOIN quantumguard.organizations AS organization ON organization.id = repository.organization_id
                WHERE organization.name = :name
                """),
                {"snapshot": digest, "name": FIXTURE_ORG},
            )
            .mappings()
            .one()
        )
        if args.action == "expire":
            if args.scan is None:
                parser.error("Supply --scan to expire a fixture report.")
            session.execute(
                text("""UPDATE quantumguard.scan_runs SET evidence_expires_at = clock_timestamp()
                    WHERE organization_id = :org AND scan_id = :scan AND status = 'completed'"""),
                {"org": scope.organization_id, "scan": args.scan},
            )
            return

    if args.action == "dispatch":
        with patch.dict(
            "os.environ",
            {
                "QG_DB_USER": "quantumguard_scan_worker",
                "QG_DB_PASSWORD": os.environ["QG_SCAN_WORKER_DB_PASSWORD"],
            },
        ):
            result = dispatch_main(
                [
                    str(scope.organization_id),
                    "--once",
                    "--socket",
                    "/run/quantumguard-docker.sock",
                    "--binding",
                    str(scope.application_id),
                    str(scope.repository_id),
                    scope.snapshot,
                    os.environ["QG_TEST_SCANNER_IMAGE"],
                ]
            )
        if result != 0:
            raise RuntimeError("The dispatch command failed.")
        return
    worker_database = Database(
        settings.model_copy(
            update={
                "db_user": "quantumguard_scan_worker",
                "db_password": SecretStr(os.environ["QG_SCAN_WORKER_DB_PASSWORD"]),
            }
        )
    )
    worker = ScanWorker(worker_database, scope.organization_id)
    runner = DockerScanRunner(Path("/run/quantumguard-docker.sock"))
    dispatcher = ScanDispatcher(
        worker, runner, {scope: os.environ["QG_TEST_SCANNER_IMAGE"]}
    )
    if args.action == "wait-for-cancel":
        # Hold report collection so the browser can request cancellation on a live lease.
        deadline = monotonic() + 30

        def wait_for_browser(_container_id: str, _started_at: float) -> None:
            if monotonic() > deadline:
                raise RunnerError("scanner_failed")

        with (
            patch("app.scan_dispatch.HEARTBEAT_SECONDS", 1),
            patch.object(runner, "poll", wait_for_browser),
        ):
            scan_id = dispatcher.run_next()
    else:
        poll = runner.poll

        def simulate_partial(container_id: str, started_at: float) -> ScanOutput | None:
            output = poll(container_id, started_at)
            if output is None or output.exit_code != 0:
                return output
            report = ScannerReportV13.model_validate_json(output.report)
            partial = report.model_copy(
                update={
                    "status": "partial",
                    "coverage": report.coverage.model_copy(
                        update={"traversal_complete": False}
                    ),
                    "warnings": [DiscoveryWarning(code="deadline", count=1)],
                }
            )
            return ScanOutput(3, partial.model_dump_json().encode())

        with patch.object(runner, "poll", simulate_partial):
            scan_id = dispatcher.run_next()
    if scan_id is None:
        raise RuntimeError("No fixture scan was queued.")
    print(scan_id)


if __name__ == "__main__":
    main()
