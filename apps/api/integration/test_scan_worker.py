from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from threading import Barrier, Event
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from alembic import command
from pydantic import SecretStr
from sqlalchemy import RowMapping, text
from sqlalchemy.exc import DBAPIError

from app.database import Database
from app.provision import configure_scan_worker
from app.scan_worker import ScanLease, ScanWorker
from app.settings import Settings
from integration.test_scan_jobs import ScanPersistenceTestCase


class ScanWorkerTests(ScanPersistenceTestCase):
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
        self.other_worker = ScanWorker(database, self.beta.organization_id)

    def enqueue(self, key: str = "worker-job") -> UUID:
        return self.submit(self.alpha, self.alpha_grant, key).scan_id

    def claim(self, worker: ScanWorker | None = None) -> ScanLease:
        lease = (worker or self.worker).claim_next()
        assert lease is not None
        return lease

    def read_attempt(self, lease: ScanLease) -> RowMapping:
        with self.owner.transaction() as session:
            return (
                session.execute(
                    text("""
                SELECT * FROM quantumguard.scan_attempts WHERE organization_id = :org AND id = :id
            """),
                    {"org": lease.organization_id, "id": lease.attempt_id},
                )
                .mappings()
                .one()
            )

    def read_job(self, scan_id: UUID) -> RowMapping:
        with self.owner.transaction() as session:
            return (
                session.execute(
                    text("""
                SELECT * FROM quantumguard.scan_jobs WHERE organization_id = :org AND id = :id
            """),
                    {"org": self.alpha.organization_id, "id": scan_id},
                )
                .mappings()
                .one()
            )

    def expire(self, lease: ScanLease) -> None:
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_attempts SET claimed_at = now() - interval '2 minutes',
                    lease_expires_at = now() - interval '1 minute'
                WHERE organization_id = :org AND id = :id
            """),
                {"org": lease.organization_id, "id": lease.attempt_id},
            )

    def make_ready(self, scan_id: UUID) -> None:
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.scan_jobs SET available_at = now()
                WHERE organization_id = :org AND id = :id
            """),
                {"org": self.alpha.organization_id, "id": scan_id},
            )

    def test_concurrent_claims_respect_tenant_scope_and_exclusive_ownership(
        self,
    ) -> None:
        alpha_scan = self.enqueue()
        beta_scan = self.submit(self.beta, self.beta_grant, "worker-job").scan_id
        ready = Barrier(2)

        def claim() -> ScanLease | None:
            ready.wait(timeout=5)
            return self.worker.claim_next()

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(claim)
            second = executor.submit(claim)
            leases = [
                lease
                for lease in (first.result(timeout=10), second.result(timeout=10))
                if lease
            ]
        self.assertEqual(len(leases), 1)
        lease = leases[0]
        self.assertEqual((lease.scan_id, lease.number), (alpha_scan, 1))
        self.assertEqual(
            lease.lease_expires_at - lease.claimed_at, timedelta(seconds=30)
        )
        self.assertEqual(self.read_job(alpha_scan)["started_at"], lease.claimed_at)
        self.assertEqual(self.claim(self.other_worker).scan_id, beta_scan)
        self.assertEqual(self.other_worker.renew(lease).status, "lost")
        self.assertEqual(
            self.other_worker.renew(
                replace(lease, organization_id=self.beta.organization_id)
            ).status,
            "lost",
        )

        with self.worker.database.transaction() as session:
            self.assertEqual(
                session.scalar(text("SELECT count(*) FROM quantumguard.scan_jobs")), 0
            )
        with (
            self.assertRaises(DBAPIError) as denied,
            self.worker.database.transaction() as session,
        ):
            session.execute(text("SELECT * FROM quantumguard.users"))
        self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "42501")

    def test_claim_skips_a_locked_job_and_renew_uses_database_time(self) -> None:
        locked_scan = self.enqueue("locked")
        ready_scan = self.enqueue("ready")
        with (
            ThreadPoolExecutor(max_workers=1) as executor,
            self.owner.transaction() as session,
        ):
            session.execute(
                text("""
                    SELECT id FROM quantumguard.scan_jobs WHERE organization_id = :org AND id = :id FOR UPDATE
                """),
                {"org": self.alpha.organization_id, "id": locked_scan},
            )
            lease = executor.submit(self.claim).result(timeout=5)
        self.assertEqual(lease.scan_id, ready_scan)

        with self.owner.transaction() as session:
            shortened = session.execute(
                text("""
                UPDATE quantumguard.scan_attempts SET lease_expires_at = now() + interval '5 seconds'
                WHERE organization_id = :org AND id = :id RETURNING lease_expires_at
            """),
                {"org": lease.organization_id, "id": lease.attempt_id},
            ).scalar_one()
        heartbeat = self.worker.renew(lease)
        self.assertEqual(heartbeat.status, "renewed")
        assert heartbeat.lease_expires_at is not None
        self.assertGreater(heartbeat.lease_expires_at, shortened)
        self.assertEqual(
            self.read_attempt(lease)["lease_expires_at"], heartbeat.lease_expires_at
        )
        self.expire(lease)
        self.assertEqual(self.worker.renew(lease).status, "lost")

    def test_recovery_waits_for_fence_and_exhausts_three_attempts(self) -> None:
        scan_id = self.enqueue()
        first = self.claim()
        self.expire(first)
        blocked = Mock(return_value=False)
        self.assertEqual(self.worker.recover_expired(blocked), 0)
        blocked.assert_called_once()
        self.assertEqual(self.read_attempt(first)["status"], "lease_expired")
        self.assertEqual(self.read_job(scan_id)["status"], "running")
        self.assertIsNone(self.worker.claim_next())

        previous = first
        for ordinal, delay in ((2, 5), (3, 15)):
            self.assertEqual(self.worker.recover_expired(lambda _: True), 1)
            job = self.read_job(scan_id)
            self.assertEqual(job["status"], "queued")
            with self.owner.transaction() as session:
                recovered = session.execute(
                    text("""
                    SELECT occurred_at FROM quantumguard.audit_events
                    WHERE organization_id = :org AND resource_id = :attempt AND event_type = 'scan.lease_recovered'
                """),
                    {"org": self.alpha.organization_id, "attempt": previous.attempt_id},
                ).scalar_one()
            self.assertEqual(job["available_at"] - recovered, timedelta(seconds=delay))
            self.assertIsNone(self.worker.claim_next())
            self.make_ready(scan_id)
            lease = self.claim()
            self.assertEqual(lease.number, ordinal)
            self.assertNotEqual(lease.attempt_id, previous.attempt_id)
            self.assertEqual(self.worker.renew(previous).status, "lost")
            self.assertEqual(self.read_job(scan_id)["started_at"], first.claimed_at)
            self.expire(lease)
            previous = lease

        self.assertEqual(self.worker.recover_expired(lambda _: True), 1)
        self.assertEqual(self.read_job(scan_id)["failure_code"], "attempts_exhausted")
        self.assertIsNone(self.worker.claim_next())
        unexpected_fence = Mock(return_value=True)
        self.assertEqual(self.worker.recover_expired(unexpected_fence), 0)
        unexpected_fence.assert_not_called()
        self.assert_terminal(scan_id, "failed", 3)

    def test_concurrent_recovery_checks_cancellation_before_terminal_publication(
        self,
    ) -> None:
        scan_id = self.enqueue()
        lease = self.claim()
        client, headers = self.signed_in()
        path = f"/api/v1/scans/{scan_id}/cancel"
        first_request = client.post(path, headers=headers)
        self.assertEqual(first_request.status_code, 202, first_request.text)
        self.assertIsNone(first_request.json()["finished_at"])
        retry = client.post(path, headers=headers)
        self.assertEqual(retry.status_code, 202, retry.text)
        self.assertEqual(retry.json(), first_request.json())
        heartbeat = self.worker.renew(lease)
        self.assertEqual(
            (heartbeat.status, heartbeat.lease_expires_at),
            ("cancel_requested", lease.lease_expires_at),
        )
        self.assertEqual(
            self.read_attempt(lease)["lease_expires_at"], lease.lease_expires_at
        )
        self.expire(lease)
        self.assertEqual(self.worker.recover_expired(lambda _: False), 0)
        self.assertEqual(client.post(path, headers=headers).status_code, 202)
        fence_barrier = Barrier(2)

        def fence(candidate: ScanLease) -> bool:
            self.assertEqual(candidate.attempt_id, lease.attempt_id)
            fence_barrier.wait(timeout=5)
            return True

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(self.worker.recover_expired, fence)
            second = executor.submit(self.worker.recover_expired, fence)
            self.assertCountEqual(
                (first.result(timeout=10), second.result(timeout=10)), (0, 1)
            )
        self.assert_terminal(scan_id, "cancelled", 1)
        self.assertEqual(self.read_job(scan_id)["status"], "cancelled")
        final = client.post(path, headers=headers)
        self.assertEqual(final.status_code, 200, final.text)
        self.assertEqual(final.json()["status"], "cancelled")
        self.assertEqual(
            final.json()["cancel_requested_at"],
            first_request.json()["cancel_requested_at"],
        )
        self.assertIsNone(self.worker.claim_next())

    def test_cancelling_a_queued_retry_preserves_the_existing_attempt(self) -> None:
        scan_id = self.enqueue()
        lease = self.claim()
        self.expire(lease)
        self.assertEqual(self.worker.recover_expired(lambda _: True), 1)
        self.assertEqual(self.read_job(scan_id)["status"], "queued")
        client, headers = self.signed_in()
        response = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "cancelled")
        self.assertEqual(
            [attempt["status"] for attempt in response.json()["attempts"]],
            ["lease_expired"],
        )
        self.assert_terminal(scan_id, "cancelled", None, recoveries=1)
        self.make_ready(scan_id)
        self.assertIsNone(self.worker.claim_next())

    def test_recovery_does_not_fence_a_lease_renewed_under_the_job_lock(self) -> None:
        scan_id = self.enqueue()
        lease = self.claim()
        self.expire(lease)
        observed = Event()
        mark_expired = self.worker._mark_expired
        fence = Mock(return_value=True)

        def notify(candidate: ScanLease) -> bool:
            observed.set()
            return mark_expired(candidate)

        with (
            patch.object(self.worker, "_mark_expired", side_effect=notify),
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            with self.owner.transaction() as session:
                session.execute(
                    text("""
                    SELECT id FROM quantumguard.scan_jobs WHERE organization_id = :org AND id = :id FOR UPDATE
                """),
                    {"org": lease.organization_id, "id": scan_id},
                )
                session.execute(
                    text("""
                    UPDATE quantumguard.scan_attempts SET lease_expires_at = now() + interval '30 seconds'
                    WHERE organization_id = :org AND id = :id
                """),
                    {"org": lease.organization_id, "id": lease.attempt_id},
                )
                recovered = executor.submit(self.worker.recover_expired, fence)
                self.assertTrue(observed.wait(timeout=5))
            self.assertEqual(recovered.result(timeout=5), 0)
        fence.assert_not_called()
        self.assertEqual(self.read_attempt(lease)["status"], "running")

    def test_migration_backfills_existing_submissions_without_changing_jobs(
        self,
    ) -> None:
        scan_id = self.enqueue()
        job = self.read_job(scan_id)
        command.downgrade(self.config, "0004_scan_jobs")
        self.assertEqual(self.read_job(scan_id), job)
        command.upgrade(self.config, "head")
        self.assertEqual(self.read_job(scan_id), job)
        with self.owner.transaction() as session:
            event = session.execute(
                text("""
                SELECT event_type, occurred_at, correlation_id FROM quantumguard.scan_outbox
                WHERE organization_id = :org AND aggregate_id = :id
            """),
                {"org": self.alpha.organization_id, "id": scan_id},
            ).one()
        self.assertEqual(
            event, ("scan.requested", job["queued_at"], job["correlation_id"])
        )

    def test_recovery_pages_past_attempts_whose_runner_has_not_stopped(self) -> None:
        leases = []
        for key in ("first-blocked", "second-blocked", "ready-to-retry"):
            scan_id = self.enqueue(key)
            lease = self.claim()
            self.assertEqual(lease.scan_id, scan_id)
            self.expire(lease)
            leases.append(lease)
        fence = Mock(
            side_effect=lambda lease: lease.attempt_id == leases[-1].attempt_id
        )
        with patch("app.scan_worker.RECOVERY_BATCH_SIZE", 2):
            self.assertEqual(self.worker.recover_expired(fence), 1)
        self.assertEqual(fence.call_count, 3)
        self.assertEqual(
            [self.read_job(lease.scan_id)["status"] for lease in leases],
            ["running", "running", "queued"],
        )

    def assert_terminal(
        self,
        scan_id: UUID,
        status: str,
        number: int | None,
        *,
        recoveries: int | None = None,
    ) -> None:
        with self.owner.transaction() as session:
            params = {"org": self.alpha.organization_id, "id": scan_id}
            run = session.execute(
                text("""
                SELECT status, attempt_number, finished_at FROM quantumguard.scan_runs
                WHERE organization_id = :org AND scan_id = :id
            """),
                params,
            ).one()
            events = session.execute(
                text("""
                SELECT event_type, status FROM quantumguard.scan_outbox
                WHERE organization_id = :org AND aggregate_id = :id ORDER BY occurred_at
            """),
                params,
            ).all()
            audits = session.scalar(
                text("""
                SELECT count(*) FROM quantumguard.audit_events
                WHERE organization_id = :org AND event_type = 'scan.lease_recovered'
            """),
                params,
            )
        self.assertEqual(run, (status, number, self.read_job(scan_id)["finished_at"]))
        self.assertEqual(
            events, [("scan.requested", "queued"), ("scan.completed", status)]
        )
        self.assertEqual(audits, number if recoveries is None else recoveries)
