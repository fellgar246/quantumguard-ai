import os
from functools import partial
from hashlib import sha256
from pathlib import Path
from typing import Any
from unittest import skipUnless
from unittest.mock import patch
from uuid import UUID, uuid4

from alembic import command
from pydantic import SecretStr
from sqlalchemy import RowMapping, text
from sqlalchemy.exc import DBAPIError

from app.access import context_value
from app.cbom.validation import validate_cbom
from app.database import Database
from app.provision import configure_scan_worker
from app.scan_dispatch import ScanDispatcher
from app.scan_runner import DockerScanRunner, RunnerError, ScanOutput, manifest_digest
from app.scan_worker import ScanLease, ScanWorker, SnapshotScope
from app.scanner_contract import ScannerReportV13
from app.settings import Settings
from integration.test_scan_jobs import ScanPersistenceTestCase


@skipUnless(
    os.environ.get("QG_TEST_SCANNER_IMAGE"),
    "Run make scanner-dispatch-verify to exercise Docker dispatch.",
)
class ScanDispatchTests(ScanPersistenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        settings = Settings.from_env()
        password = str(uuid4())
        with patch.dict("os.environ", {"QG_SCAN_WORKER_DB_PASSWORD": password}):
            configure_scan_worker(settings)
        database = Database(
            settings.model_copy(
                update={
                    "db_user": "quantumguard_scan_worker",
                    "db_password": SecretStr(password),
                }
            )
        )
        self.addCleanup(database.engine.dispose)
        self.worker = ScanWorker(database, self.alpha.organization_id)
        self.runner = DockerScanRunner(Path("/run/quantumguard-docker.sock"))
        self.image = os.environ["QG_TEST_SCANNER_IMAGE"]
        self.digest = manifest_digest(
            {"main.go": sha256(Path("/fixture/main.go").read_bytes()).hexdigest()}
        )

    def add_fixture(
        self, digest: str, expiry_seconds: int | None = None
    ) -> tuple[UUID, SnapshotScope]:
        with self.owner.transaction() as session:
            grant = self.add_scope(session, self.alpha, f"fixture-{uuid4()}", digest)
            if expiry_seconds is not None:
                session.execute(
                    text("""
                    UPDATE quantumguard.authorizations SET expires_at = now() + make_interval(secs => :seconds)
                    WHERE organization_id = :org AND id = :grant
                """),
                    {
                        "org": self.alpha.organization_id,
                        "grant": grant,
                        "seconds": expiry_seconds,
                    },
                )
            scope = (
                session.execute(
                    text("""
                SELECT organization_id, application_id, repository_id, snapshot
                FROM quantumguard.authorizations WHERE organization_id = :org AND id = :grant
            """),
                    {"org": self.alpha.organization_id, "grant": grant},
                )
                .mappings()
                .one()
            )
        return grant, SnapshotScope(**scope)

    def revoke(self, grant: UUID) -> None:
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.authorizations SET revoked_at = now(), revoked_by = :actor
                WHERE organization_id = :org AND id = :grant
            """),
                {
                    "org": self.alpha.organization_id,
                    "actor": self.alpha.user_id,
                    "grant": grant,
                },
            )

    def result(self, scan_id: UUID) -> RowMapping:
        with self.owner.transaction() as session:
            return (
                session.execute(
                    text("""
                SELECT run.status, run.failure_code, stored.report, stored.input_manifest_digest,
                    stored.processed_manifest_digest, attempt.dispatched_at
                FROM quantumguard.scan_runs AS run
                JOIN quantumguard.scan_attempts AS attempt
                  ON (attempt.organization_id, attempt.scan_id, attempt.number) =
                     (run.organization_id, run.scan_id, run.attempt_number)
                LEFT JOIN quantumguard.scan_reports AS stored
                  ON (stored.organization_id, stored.scan_id) = (run.organization_id, run.scan_id)
                WHERE run.organization_id = :org AND run.scan_id = :id
            """),
                    {"org": self.alpha.organization_id, "id": scan_id},
                )
                .mappings()
                .one()
            )

    def test_authorized_fixture_runs_in_isolation_and_publishes_validated_evidence(
        self,
    ) -> None:
        grant, scope = self.add_fixture(self.digest)
        client, headers = self.signed_in()
        submission_headers = {**headers, "Idempotency-Key": "dispatch-fixture"}
        payload = {"authorization_id": str(grant)}
        accepted = client.post(
            "/api/v1/scans", headers=submission_headers, json=payload
        )
        self.assertEqual(accepted.status_code, 202, accepted.text)
        scan_id = UUID(accepted.json()["id"])
        location = accepted.headers["Location"]
        queued = client.get(location, headers=headers)
        self.assertEqual(queued.status_code, 200, queued.text)
        self.assertEqual(queued.json()["status"], "queued")
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        actual_start = self.runner.start
        ids: list[str] = []

        def check_isolation(container_id: str) -> None:
            ids.append(container_id)
            config = self.runner.inspect(container_id)
            host = config["HostConfig"]
            self.assertEqual(config["Mounts"], [])
            self.assertEqual(config["Config"]["User"], "65532:65532")
            self.assertEqual(host["NetworkMode"], "none")
            self.assertTrue(host["ReadonlyRootfs"])
            self.assertFalse(host["Privileged"])
            self.assertEqual(host["CapDrop"], ["ALL"])
            self.assertFalse(
                any(
                    "PASSWORD" in value or "DOCKER" in value
                    for value in config["Config"]["Env"] or []
                )
            )
            with (
                self.assertRaises(DBAPIError) as locked,
                self.owner.transaction() as session,
            ):
                session.execute(
                    text("""
                    SELECT id FROM quantumguard.authorizations
                    WHERE organization_id = :org AND id = :grant FOR UPDATE NOWAIT
                """),
                    {"org": self.alpha.organization_id, "grant": grant},
                )
            self.assertEqual(getattr(locked.exception.orig, "sqlstate", None), "55P03")
            actual_start(container_id)

        with patch.object(self.runner, "start", side_effect=check_isolation):
            self.assertEqual(dispatcher.run_next(), scan_id)
        self.assertEqual(len(ids), 1)
        with self.assertRaises(RunnerError):
            self.runner.inspect(ids[0])

        result = self.result(scan_id)
        self.assertEqual(
            (result["status"], result["failure_code"]), ("completed", None)
        )
        self.assertIsNotNone(result["dispatched_at"])
        self.assertEqual(result["input_manifest_digest"], self.digest)
        report = result["report"]
        self.assertEqual(result["processed_manifest_digest"], report["snapshot_id"])
        self.assertNotEqual(self.digest, report["snapshot_id"])
        self.assertEqual(report["schema_version"], "1.3")
        self.assertEqual(report["coverage"]["files_analyzed"], 1)
        self.assertEqual(
            {record["algorithm_id"] for record in report["evidence"]}, {"md5", "rsa"}
        )
        self.assertTrue(
            all(record["path"].startswith("source/") for record in report["evidence"])
        )
        status = client.get(location, headers=headers)
        self.assertEqual(status.status_code, 200, status.text)
        visible = status.json()
        self.assertEqual(visible["status"], "completed")
        self.assertEqual(visible["evidence_status"], "available")
        self.assertEqual(visible["report"]["evidence_count"], 2)
        self.assertEqual(visible["report"]["input_manifest_digest"], self.digest)
        self.assertEqual(visible["attempts"][0]["status"], "completed")
        self.assertNotIn("evidence", visible["report"])
        self.assertNotIn("lease_expires_at", visible["attempts"][0])
        evidence = client.get(f"{location}/evidence", headers=headers)
        self.assertEqual(evidence.status_code, 200, evidence.text)
        observations = [item["observation"] for item in evidence.json()["items"]]
        self.assertCountEqual(observations, report["evidence"])
        application_id = visible["scope"]["application_id"]
        inventory = client.get(
            f"/api/v1/applications/{application_id}/inventory",
            headers=headers,
            params={"scan_id": visible["id"], "asset_type": "algorithm"},
        )
        self.assertEqual(inventory.status_code, 200, inventory.text)
        self.assertEqual(inventory.json()["snapshot"], visible["scope"]["snapshot"])
        assets = inventory.json()["items"]
        self.assertEqual(
            [item["asset_id"] for item in assets],
            sorted(observation["asset_id"] for observation in observations),
        )
        self.assertTrue(
            all(
                (item["source_count"], item["usage_count"]) == (1, 1) for item in assets
            )
        )
        cbom = client.get(f"{location}/cbom", headers=headers)
        self.assertEqual(cbom.status_code, 200, cbom.text)
        document = cbom.json()
        validate_cbom(document)
        self.assertCountEqual(
            [(item["bom-ref"], item["name"]) for item in document["components"]],
            [
                (f"urn:quantumguard:asset:algorithm:{item['asset_id'].removeprefix('sha256:')}", item["algorithm_id"])
                for item in observations
            ],
        )
        for observation in observations:
            self.assertNotIn(observation["path"], cbom.text)
        self.assertEqual(client.get(f"{location}/cbom", headers=headers).content, cbom.content)
        history = client.get(
            "/api/v1/scans", headers=headers, params={"status": "completed"}
        )
        self.assertEqual(history.status_code, 200, history.text)
        summary = {
            name: value
            for name, value in visible.items()
            if name not in {"attempts", "report"}
        }
        self.assertEqual(history.json(), {"items": [summary], "next_cursor": None})
        replay = client.post("/api/v1/scans", headers=submission_headers, json=payload)
        self.assertEqual(replay.status_code, 202, replay.text)
        self.assertEqual(replay.json(), visible)
        self.assertIsNone(dispatcher.run_next())
        late = client.post(f"{location}/cancel", headers=headers)
        self.assertEqual(
            (late.status_code, late.json()["code"]), (409, "scan_terminal")
        )
        self.assertEqual(client.get(location, headers=headers).json(), visible)

        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        foreign = beta.get(location, headers=beta_headers)
        self.assertEqual(
            (foreign.status_code, foreign.json()["code"]), (404, "not_found")
        )
        with self.runtime.transaction() as session:
            context_value(session, "organization", self.beta.organization_id)
            self.assertIsNone(
                session.scalar(
                    text(
                        "SELECT summary FROM quantumguard.scan_reports WHERE scan_id = :id"
                    ),
                    {"id": scan_id},
                )
            )

        # An existing report can acquire the status projection without changing its evidence.
        command.downgrade(self.config, "0006_scan_dispatch")
        command.upgrade(self.config, "head")
        self.assertEqual(client.get(location, headers=headers).json(), visible)
        restored = client.get(f"{location}/evidence", headers=headers)
        self.assertEqual(restored.status_code, 200, restored.text)
        self.assertCountEqual(
            [item["observation"] for item in restored.json()["items"]], observations
        )
        with (
            self.assertRaises(DBAPIError) as denied,
            self.runtime.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(text("SELECT report FROM quantumguard.scan_reports"))
        self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "42501")

        params = {"org": self.alpha.organization_id, "id": scan_id}
        with self.owner.transaction() as session:
            deadline = session.execute(
                text("""
                UPDATE quantumguard.scan_runs SET evidence_expires_at = now() - interval '1 second'
                WHERE organization_id = :org AND scan_id = :id RETURNING evidence_expires_at
            """),
                params,
            ).scalar_one()
            session.execute(
                text("""
                UPDATE quantumguard.scan_reports SET expires_at = :deadline
                WHERE organization_id = :org AND scan_id = :id
            """),
                {**params, "deadline": deadline},
            )
        expired = client.get(location, headers=headers)
        self.assertEqual(expired.status_code, 200, expired.text)
        self.assertEqual(expired.json()["status"], "completed")
        self.assertEqual(expired.json()["evidence_status"], "expired")
        self.assertIsNone(expired.json()["report"])
        self.assertTrue(expired.json()["evidence_expires_at"].endswith("Z"))
        history = client.get("/api/v1/scans", headers=headers)
        self.assertEqual(history.status_code, 200, history.text)
        self.assertEqual(history.json()["items"][0]["evidence_status"], "expired")
        with self.owner.transaction() as session:
            session.execute(
                text("""
                DELETE FROM quantumguard.scan_reports WHERE organization_id = :org AND scan_id = :id
            """),
                params,
            )
        self.assertEqual(client.get(location, headers=headers).json(), expired.json())

    def test_running_fixture_is_cancelled_after_the_runner_confirms_cleanup(
        self,
    ) -> None:
        grant, scope = self.add_fixture(self.digest)
        client, headers = self.signed_in()
        scan_id = self.submit(self.alpha, grant, "live-cancellation").scan_id
        path = f"/api/v1/scans/{scan_id}"
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        container_id: str | None = None
        requested_at: str | None = None
        actual_fence = self.runner.fence

        def request_cancel(running_container: str, _: float) -> None:
            nonlocal container_id, requested_at
            container_id = running_container
            accepted = client.post(f"{path}/cancel", headers=headers)
            self.assertEqual(accepted.status_code, 202, accepted.text)
            self.assertEqual(accepted.json()["status"], "running")
            self.assertEqual(accepted.json()["attempts"][0]["status"], "running")
            requested_at = accepted.json()["cancel_requested_at"]
            self.assertIsNotNone(requested_at)

        def check_pending_before_cleanup(lease: ScanLease) -> bool:
            pending = client.get(path, headers=headers)
            self.assertEqual(pending.json()["status"], "running")
            self.assertIsNone(pending.json()["finished_at"])
            return actual_fence(lease)

        with (
            patch("app.scan_dispatch.HEARTBEAT_SECONDS", 0),
            patch.object(self.runner, "poll", side_effect=request_cancel) as poll,
            patch.object(
                self.runner, "fence", side_effect=check_pending_before_cleanup
            ) as fence,
        ):
            self.assertEqual(dispatcher.run_next(), scan_id)
        poll.assert_called_once()
        fence.assert_called_once()
        assert container_id is not None
        with self.assertRaises(RunnerError):
            self.runner.inspect(container_id)
        response = client.post(f"{path}/cancel", headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "cancelled")
        self.assertEqual(response.json()["attempts"][0]["status"], "cancelled")
        self.assertEqual(response.json()["cancel_requested_at"], requested_at)
        self.assertIsNotNone(response.json()["finished_at"])
        self.assertIsNone(self.result(scan_id)["report"])

    def test_cancellation_before_publication_discards_validated_report(self) -> None:
        grant, scope = self.add_fixture(self.digest)
        client, headers = self.signed_in()
        scan_id = self.submit(self.alpha, grant, "cancel-before-publication").scan_id
        path = f"/api/v1/scans/{scan_id}/cancel"
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        publish = self.worker.finish_dispatch

        def cancel_before_publish(
            lease: ScanLease, outcome: ScannerReportV13 | str
        ) -> bool:
            self.assertIsInstance(outcome, ScannerReportV13)
            accepted = client.post(path, headers=headers)
            self.assertEqual(accepted.status_code, 202, accepted.text)
            return publish(lease, outcome)

        with patch.object(
            self.worker, "finish_dispatch", side_effect=cancel_before_publish
        ):
            self.assertEqual(dispatcher.run_next(), scan_id)
        result = self.result(scan_id)
        self.assertEqual(result["status"], "cancelled")
        self.assertIsNone(result["report"])

    def test_revocation_between_snapshot_preparation_and_launch_blocks_start(
        self,
    ) -> None:
        grant, scope = self.add_fixture(self.digest)
        scan_id = self.submit(self.alpha, grant, "dispatch-revoked").scan_id
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        prepare = self.runner.prepare

        def prepare_then_revoke(lease: ScanLease, image: str, digest: str) -> str:
            container_id = prepare(lease, image, digest)
            self.revoke(grant)
            return container_id

        with (
            patch.object(self.runner, "prepare", side_effect=prepare_then_revoke),
            patch.object(self.runner, "start") as start,
        ):
            self.assertEqual(dispatcher.run_next(), scan_id)
        start.assert_not_called()
        self.assert_denied(scan_id, "authorization_inactive")

    def test_expired_grant_after_enqueue_blocks_preparation(self) -> None:
        grant, scope = self.add_fixture(self.digest, expiry_seconds=2)
        scan_id = self.submit(self.alpha, grant, "dispatch-expired").scan_id
        with self.owner.transaction() as session:
            session.execute(
                text("""
                SELECT pg_sleep(GREATEST(EXTRACT(EPOCH FROM (expires_at - clock_timestamp())), 0) + 0.01)
                FROM quantumguard.authorizations WHERE organization_id = :org AND id = :grant
            """),
                {"org": self.alpha.organization_id, "grant": grant},
            )
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        with patch.object(self.runner, "prepare") as prepare:
            self.assertEqual(dispatcher.run_next(), scan_id)
        prepare.assert_not_called()
        self.assert_denied(scan_id, "authorization_inactive")

    def test_mismatched_manifest_blocks_scanner_start(self) -> None:
        grant, scope = self.add_fixture("sha256:" + "0" * 64)
        scan_id = self.submit(self.alpha, grant, "dispatch-mismatch").scan_id
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        with patch.object(self.runner, "start") as start:
            self.assertEqual(dispatcher.run_next(), scan_id)
        start.assert_not_called()
        self.assert_denied(scan_id, "snapshot_mismatch")

    def test_revocation_before_publication_discards_scanner_report(self) -> None:
        grant, scope = self.add_fixture(self.digest)
        scan_id = self.submit(self.alpha, grant, "dispatch-publication-revoked").scan_id
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        poll = self.runner.poll

        def poll_and_revoke(container_id: str, started_at: float) -> ScanOutput | None:
            result = poll(container_id, started_at)
            if result is not None:
                self.assertEqual(result.exit_code, 0)
                self.revoke(grant)
            return result

        with patch.object(self.runner, "poll", side_effect=poll_and_revoke):
            self.assertEqual(dispatcher.run_next(), scan_id)
        result = self.result(scan_id)
        self.assertIsNotNone(result["dispatched_at"])
        self.assertEqual(
            (result["status"], result["failure_code"], result["report"]),
            ("failed", "authorization_inactive", None),
        )

    def test_recovery_fences_a_prepared_or_launched_container(self) -> None:
        grant, scope = self.add_fixture(self.digest)
        for launched in (False, True):
            with self.subTest(launched=launched):
                scan_id = self.submit(
                    self.alpha, grant, f"interrupted-launch-{launched}"
                ).scan_id
                lease = self.worker.claim_next()
                assert lease is not None
                self.assertEqual(lease.scan_id, scan_id)
                container_id = self.runner.prepare(lease, self.image, scope.snapshot)
                self.addCleanup(self.runner.fence, lease)
                if launched:
                    self.assertTrue(
                        self.worker.start_dispatch(
                            lease, scope, partial(self.runner.start, container_id)
                        )
                    )
                self.expire_fixture_attempt(scan_id)
                self.assertEqual(self.worker.recover_expired(lambda _: False), 0)
                self.assertIsNone(self.worker.claim_next())
                self.assertEqual(self.worker.recover_expired(self.runner.fence), 1)
                with self.assertRaises(RunnerError):
                    self.runner.inspect(container_id)
                self.finish_recovered_scan(scan_id, scope)

    def test_interruption_during_publication_rolls_back_terminal_writes(self) -> None:
        grant, scope = self.add_fixture(self.digest)
        client, headers = self.signed_in()
        scan_id = self.submit(self.alpha, grant, "interrupted-publication").scan_id
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        finish_job = self.worker._finish_job

        def interrupt_after_terminal_writes(*args: Any, **kwargs: Any) -> None:
            finish_job(*args, **kwargs)
            raise RuntimeError("Fixture interrupted publication")

        with (
            patch.object(
                self.worker, "_finish_job", side_effect=interrupt_after_terminal_writes
            ),
            self.assertRaisesRegex(RuntimeError, "Fixture interrupted publication"),
        ):
            dispatcher.run_next()
        status = client.get(f"/api/v1/scans/{scan_id}", headers=headers)
        self.assertEqual(status.status_code, 200, status.text)
        self.assertEqual(status.json()["status"], "running")
        self.assertIsNone(status.json()["report"])
        with self.owner.transaction() as session:
            self.assertEqual(
                session.scalar(
                    text("""
                SELECT count(*) FROM quantumguard.scan_outbox
                WHERE aggregate_id = :scan AND event_type = 'scan.completed'
                """),
                    {"scan": scan_id},
                ),
                0,
            )

        self.expire_fixture_attempt(scan_id)
        self.assertEqual(self.worker.recover_expired(self.runner.fence), 1)
        self.finish_recovered_scan(scan_id, scope)

    def expire_fixture_attempt(self, scan_id: UUID) -> None:
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_attempts SET claimed_at = now() - interval '2 minutes',
                    lease_expires_at = now() - interval '1 minute'
                WHERE organization_id = :org AND scan_id = :scan AND status = 'running'
                """),
                {"org": self.alpha.organization_id, "scan": scan_id},
            )

    def finish_recovered_scan(self, scan_id: UUID, scope: SnapshotScope) -> None:
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_jobs SET available_at = now()
                WHERE organization_id = :org AND id = :scan AND status = 'queued'
                """),
                {"org": self.alpha.organization_id, "scan": scan_id},
            )
        self.assertEqual(
            ScanDispatcher(self.worker, self.runner, {scope: self.image}).run_next(),
            scan_id,
        )
        self.assertEqual(self.result(scan_id)["status"], "completed")
        with self.owner.transaction() as session:
            events = session.scalars(
                text("""
                SELECT status FROM quantumguard.scan_outbox
                WHERE aggregate_id = :scan AND event_type = 'scan.completed'
                """),
                {"scan": scan_id},
            ).all()
            attempts = session.scalars(
                text("""
                SELECT status FROM quantumguard.scan_attempts WHERE scan_id = :scan ORDER BY number
                """),
                {"scan": scan_id},
            ).all()
        self.assertEqual(events, ["completed"])
        self.assertEqual(attempts, ["lease_expired", "completed"])

    def test_worker_grants_allow_locking_but_cannot_change_authorizations(self) -> None:
        with (
            self.assertRaises(DBAPIError) as denied,
            self.worker.database.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(
                text("""
                UPDATE quantumguard.authorizations SET revoked_at = NULL
                WHERE organization_id = :org AND id = :grant
            """),
                {"org": self.alpha.organization_id, "grant": self.alpha_grant},
            )
        self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "42501")

    def test_inconsistent_exit_code_keeps_report_out_of_storage(self) -> None:
        grant, scope = self.add_fixture(self.digest)
        scan_id = self.submit(self.alpha, grant, "dispatch-invalid-output").scan_id
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        poll = self.runner.poll

        def inconsistent_exit(
            container_id: str, started_at: float
        ) -> ScanOutput | None:
            output = poll(container_id, started_at)
            if output is None:
                return None
            self.assertEqual(output.exit_code, 0)
            return ScanOutput(3, output.report)

        with patch.object(self.runner, "poll", side_effect=inconsistent_exit):
            self.assertEqual(dispatcher.run_next(), scan_id)
        result = self.result(scan_id)
        self.assertEqual(
            (result["status"], result["failure_code"], result["report"]),
            ("failed", "invalid_report", None),
        )

    def test_requester_demoted_before_start_cannot_run_fixture(self) -> None:
        grant, scope = self.add_fixture(self.digest)
        scan_id = self.submit(self.analyst, grant, "dispatch-demoted").scan_id
        dispatcher = ScanDispatcher(self.worker, self.runner, {scope: self.image})
        prepare = self.runner.prepare

        def prepare_then_demote(lease: ScanLease, image: str, digest: str) -> str:
            container_id = prepare(lease, image, digest)
            with self.owner.transaction() as session:
                session.execute(
                    text("""
                    UPDATE quantumguard.memberships SET role = 'viewer'
                    WHERE organization_id = :org AND user_id = :user_id
                """),
                    {
                        "org": self.alpha.organization_id,
                        "user_id": self.analyst.user_id,
                    },
                )
            return container_id

        with (
            patch.object(self.runner, "prepare", side_effect=prepare_then_demote),
            patch.object(self.runner, "start") as start,
        ):
            self.assertEqual(dispatcher.run_next(), scan_id)
        start.assert_not_called()
        self.assert_denied(scan_id, "requester_not_permitted")

    def assert_denied(self, scan_id: UUID, failure: str) -> None:
        result = self.result(scan_id)
        self.assertEqual(
            (
                result["status"],
                result["failure_code"],
                result["dispatched_at"],
                result["report"],
            ),
            ("failed", failure, None, None),
        )
        with self.owner.transaction() as session:
            outcome = session.execute(
                text("""
                SELECT outcome FROM quantumguard.audit_events
                WHERE organization_id = :org AND resource_id = :scan AND event_type = 'scan.dispatch_denied'
            """),
                {"org": self.alpha.organization_id, "scan": scan_id},
            ).scalar_one()
        self.assertEqual(outcome, "denied")
