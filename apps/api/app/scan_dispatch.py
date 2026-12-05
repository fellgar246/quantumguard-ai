"""Connect a scoped worker to its trusted scanner runner."""

import argparse
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from time import monotonic, sleep
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from app.database import Database
from app.scan_runner import DIGEST, DockerScanRunner, RunnerError, ScanOutput
from app.scan_worker import ScanLease, ScanWorker, SnapshotScope
from app.scanner_contract import MAX_REPORT_BYTES, ScannerReportV13
from app.settings import Settings

HEARTBEAT_SECONDS = 10
POLL_SECONDS = 0.25


class ScanDispatcher:
    def __init__(
        self,
        worker: ScanWorker,
        runner: DockerScanRunner,
        snapshots: Mapping[SnapshotScope, str],
    ) -> None:
        self.worker = worker
        self.runner = runner
        self.snapshots = snapshots

    def run_next(self) -> UUID | None:
        self.worker.recover_expired(self.runner.fence)
        lease = self.worker.claim_next()
        if lease is None:
            return None
        scope = self.worker.snapshot_scope(lease)
        if scope is None:
            return lease.scan_id

        try:
            image = self.snapshots.get(scope)
            if image is None:
                raise RunnerError("snapshot_unavailable")
            container_id = self.runner.prepare(lease, image, scope.snapshot)
            started_at = monotonic()
            if not self.worker.start_dispatch(
                lease, scope, lambda: self.runner.start(container_id)
            ):
                return lease.scan_id
            outcome = self._wait(lease, container_id, started_at)
        except RunnerError as error:
            outcome = error.code
        finally:
            stopped = self.runner.fence(lease)

        if stopped and outcome is not None:
            self.worker.finish_dispatch(lease, outcome)
        return lease.scan_id

    def _wait(
        self, lease: ScanLease, container_id: str, started_at: float
    ) -> ScannerReportV13 | str | None:
        heartbeat_at = started_at + HEARTBEAT_SECONDS
        while True:
            now = monotonic()
            if now >= heartbeat_at:
                heartbeat = self.worker.renew(lease)
                if heartbeat.status == "cancel_requested":
                    return "runner_interrupted"
                if heartbeat.status == "lost":
                    return None
                heartbeat_at = now + HEARTBEAT_SECONDS
            output = self.runner.poll(container_id, started_at)
            if output is not None:
                return self._validate_output(output)
            sleep(POLL_SECONDS)

    @staticmethod
    def _validate_output(output: ScanOutput) -> ScannerReportV13 | str:
        if output.exit_code == 2:
            return "scanner_rejected"
        if output.exit_code not in {0, 3}:
            return "scanner_failed"
        if len(output.report) > MAX_REPORT_BYTES:
            return "invalid_report"
        try:
            report = ScannerReportV13.model_validate_json(output.report)
        except ValidationError:
            return "invalid_report"
        if report.status != ("completed" if output.exit_code == 0 else "partial"):
            return "invalid_report"
        return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("organization", type=UUID)
    parser.add_argument(
        "--binding",
        nargs=4,
        action="append",
        required=True,
        metavar=("APPLICATION", "REPOSITORY", "SNAPSHOT", "IMAGE_ID"),
        help="Bind an authorized manifest digest to a pinned scanner image ID.",
    )
    parser.add_argument("--socket", type=Path, default=Path("/var/run/docker.sock"))
    parser.add_argument(
        "--once", action="store_true", help="Process at most one available scan."
    )
    args = parser.parse_args(argv)
    database = None
    try:
        settings = Settings.from_env()
        if settings.db_user != "quantumguard_scan_worker":
            parser.error("QG_DB_USER must be quantumguard_scan_worker.")
        bindings: dict[SnapshotScope, str] = {}
        for application, repository, snapshot, image in args.binding:
            scope = SnapshotScope(
                args.organization, UUID(application), UUID(repository), snapshot
            )
            if (
                scope in bindings
                or not DIGEST.fullmatch(snapshot)
                or not DIGEST.fullmatch(image)
            ):
                parser.error(
                    "Each binding needs a distinct scope and two complete SHA-256 digests."
                )
            bindings[scope] = image
        database = Database(settings)
        runner = DockerScanRunner(args.socket)
        dispatcher = ScanDispatcher(
            ScanWorker(database, args.organization), runner, bindings
        )
        while True:
            scan_id = dispatcher.run_next()
            if scan_id is not None:
                print(f"Processed scan {scan_id}.", flush=True)
            if args.once:
                return 0
            if scan_id is None:
                sleep(1)
    except KeyboardInterrupt:
        return 0
    except (SQLAlchemyError, ValueError):
        print("Scan dispatch failed. Check the worker configuration.", file=sys.stderr)
        return 1
    finally:
        if database is not None:
            database.engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
