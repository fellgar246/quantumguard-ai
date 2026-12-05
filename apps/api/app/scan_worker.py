"""Claim, heartbeat and recover scans within one worker organization."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import RowMapping, text
from sqlalchemy.orm import Session

from app.access import context_value, record_audit
from app.database import Database
from app.scanner_contract import ScannerReportV13

LEASE_SECONDS = 30
RETRY_SECONDS = (5, 15)
MAX_ATTEMPTS = len(RETRY_SECONDS) + 1
RECOVERY_BATCH_SIZE = 32


@dataclass(frozen=True)
class ScanLease:
    organization_id: UUID
    scan_id: UUID
    attempt_id: UUID
    number: int
    claimed_at: datetime
    lease_expires_at: datetime


@dataclass(frozen=True)
class Heartbeat:
    status: Literal["renewed", "cancel_requested", "lost"]
    lease_expires_at: datetime | None = None


@dataclass(frozen=True)
class SnapshotScope:
    organization_id: UUID
    application_id: UUID
    repository_id: UUID
    snapshot: str


class ScanWorker:
    """Lease operations for a dedicated worker database login and tenant."""

    def __init__(self, database: Database, organization_id: UUID) -> None:
        self.database = database
        self.organization_id = organization_id

    @contextmanager
    def _transaction(self) -> Iterator[Session]:
        with self.database.transaction() as session:
            session.execute(text("SET LOCAL lock_timeout = '3s'"))
            context_value(session, "organization", self.organization_id)
            yield session

    def claim_next(self) -> ScanLease | None:
        """Lock the next ready job and commit its attempt together with the claim."""
        with self._transaction() as session:
            scan_id = session.scalar(
                text("""
                SELECT job.id FROM quantumguard.scan_jobs AS job
                WHERE job.organization_id = :org AND job.status = 'queued'
                  AND job.available_at <= statement_timestamp() AND job.cancel_requested_at IS NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM quantumguard.scan_attempts AS attempt
                      WHERE (attempt.organization_id, attempt.scan_id) = (job.organization_id, job.id)
                        AND (attempt.status = 'running' OR attempt.number >= :max_attempts)
                  )
                ORDER BY job.available_at, job.id
                LIMIT 1 FOR UPDATE OF job SKIP LOCKED
            """),
                {"org": self.organization_id, "max_attempts": MAX_ATTEMPTS},
            )
            if scan_id is None:
                return None

            attempt_id = uuid4()
            keys = {
                "org": self.organization_id,
                "scan_id": scan_id,
                "attempt_id": attempt_id,
            }
            attempt = (
                session.execute(
                    text("""
                WITH tick AS MATERIALIZED (SELECT clock_timestamp() AS at)
                INSERT INTO quantumguard.scan_attempts
                    (organization_id, scan_id, id, number, status, claimed_at, lease_expires_at)
                SELECT :org, :scan_id, :attempt_id,
                    1 + (SELECT COALESCE(max(number), 0) FROM quantumguard.scan_attempts
                         WHERE organization_id = :org AND scan_id = :scan_id),
                    'running', tick.at, tick.at + make_interval(secs => :lease_seconds)
                FROM tick
                RETURNING number, claimed_at, lease_expires_at
            """),
                    {**keys, "lease_seconds": LEASE_SECONDS},
                )
                .mappings()
                .one()
            )
            session.execute(
                text("""
                UPDATE quantumguard.scan_jobs SET status = 'running', started_at = COALESCE(started_at, :claimed_at)
                WHERE organization_id = :org AND id = :scan_id
            """),
                {**keys, "claimed_at": attempt["claimed_at"]},
            )
            return ScanLease(self.organization_id, scan_id, attempt_id, **attempt)

    def renew(self, lease: ScanLease) -> Heartbeat:
        """Renew the current live attempt or tell the runner to stop using it."""
        with self._transaction() as session:
            job = self._lock_running_job(session, lease)
            if job is None:
                return Heartbeat("lost")
            if job["cancel_requested_at"] is not None:
                expires = session.scalar(
                    text("""
                    SELECT lease_expires_at FROM quantumguard.scan_attempts
                    WHERE organization_id = :org AND scan_id = :scan_id AND id = :attempt_id
                      AND status = 'running' AND lease_expires_at > clock_timestamp()
                """),
                    self._keys(lease),
                )
                return (
                    Heartbeat("cancel_requested", expires)
                    if expires
                    else Heartbeat("lost")
                )

            expires = session.scalar(
                text("""
                WITH tick AS MATERIALIZED (SELECT clock_timestamp() AS at)
                UPDATE quantumguard.scan_attempts AS attempt
                SET lease_expires_at = GREATEST(attempt.lease_expires_at, tick.at + make_interval(secs => :lease_seconds))
                FROM tick
                WHERE attempt.organization_id = :org AND attempt.scan_id = :scan_id AND attempt.id = :attempt_id
                  AND attempt.status = 'running' AND attempt.lease_expires_at > tick.at
                RETURNING attempt.lease_expires_at
            """),
                {**self._keys(lease), "lease_seconds": LEASE_SECONDS},
            )
            return Heartbeat("renewed", expires) if expires else Heartbeat("lost")

    def snapshot_scope(self, lease: ScanLease) -> SnapshotScope | None:
        with self._transaction() as session:
            job = self._lock_running_job(session, lease)
            if job is None or self._live_attempt(session, lease) is None:
                return None
            if job["cancel_requested_at"] is not None:
                self._finish_attempt(session, lease, job, "cancelled")
                return None
            failure = self._authorization_failure(session, job)
            if failure is not None:
                self._finish_attempt(session, lease, job, "failed", failure)
                return None
            return self._scope(job)

    def start_dispatch(
        self, lease: ScanLease, scope: SnapshotScope, start: Callable[[], None]
    ) -> bool:
        """Keep the job, membership and grant locked through the bounded start call."""
        with self._transaction() as session:
            job = self._lock_running_job(session, lease)
            attempt = self._live_attempt(session, lease) if job is not None else None
            if job is None or attempt is None or attempt["dispatched_at"] is not None:
                return False
            if job["cancel_requested_at"] is not None:
                self._finish_attempt(session, lease, job, "cancelled")
                return False
            failure = self._authorization_failure(session, job)
            if failure is not None or self._scope(job) != scope:
                self._finish_attempt(
                    session, lease, job, "failed", failure or "snapshot_mismatch"
                )
                return False
            started = session.scalar(
                text("""
                UPDATE quantumguard.scan_attempts SET dispatched_at = clock_timestamp()
                WHERE organization_id = :org AND scan_id = :scan_id AND id = :attempt_id
                  AND lease_expires_at > clock_timestamp()
                RETURNING id
            """),
                self._keys(lease),
            )
            if started is None:
                return False
            start()
            return True

    def finish_dispatch(
        self, lease: ScanLease, outcome: ScannerReportV13 | str
    ) -> bool:
        """Publish only after the runner confirms the process has stopped."""
        with self._transaction() as session:
            job = self._lock_running_job(session, lease)
            attempt = self._live_attempt(session, lease) if job is not None else None
            if job is None or attempt is None:
                return False
            if job["cancel_requested_at"] is not None:
                return (
                    self._finish_attempt(session, lease, job, "cancelled") is not None
                )
            failure = self._authorization_failure(session, job)
            if failure is not None:
                return (
                    self._finish_attempt(session, lease, job, "failed", failure)
                    is not None
                )
            elif isinstance(outcome, str):
                return (
                    self._finish_attempt(session, lease, job, "failed", outcome)
                    is not None
                )
            elif attempt["dispatched_at"] is not None:
                days = session.execute(
                    text("""SELECT evidence_retention_days FROM quantumguard.organizations
                        WHERE id = :org FOR SHARE"""),
                    {"org": self.organization_id},
                ).scalar_one()
                retention = timedelta(days=days)
                finished_at = self._finish_attempt(
                    session, lease, job, outcome.status, evidence_retention=retention
                )
                if finished_at is None:
                    return False
                session.execute(
                    text("""
                    INSERT INTO quantumguard.scan_reports
                        (organization_id, scan_id, input_manifest_digest, processed_manifest_digest, expires_at, report)
                    VALUES (:org, :scan_id, :input_digest, :processed_digest,
                        :expires_at, CAST(:report AS jsonb))
                """),
                    {
                        **self._keys(lease),
                        "input_digest": job["snapshot"],
                        "processed_digest": outcome.snapshot_id,
                        "expires_at": finished_at + retention,
                        "report": outcome.model_dump_json(),
                    },
                )
            else:
                return False
            return True

    def _scope(self, job: RowMapping) -> SnapshotScope:
        return SnapshotScope(
            self.organization_id,
            job["application_id"],
            job["repository_id"],
            job["snapshot"],
        )

    def _live_attempt(self, session: Session, lease: ScanLease) -> RowMapping | None:
        return (
            session.execute(
                text("""
            SELECT dispatched_at FROM quantumguard.scan_attempts
            WHERE organization_id = :org AND scan_id = :scan_id AND id = :attempt_id
              AND status = 'running' AND lease_expires_at > clock_timestamp()
        """),
                self._keys(lease),
            )
            .mappings()
            .one_or_none()
        )

    def _authorization_failure(self, session: Session, job: RowMapping) -> str | None:
        role = session.scalar(
            text("""
            SELECT role FROM quantumguard.memberships
            WHERE organization_id = :org AND user_id = :user_id AND active FOR SHARE
        """),
            {"org": self.organization_id, "user_id": job["requested_by"]},
        )
        if role not in {"admin", "analyst"}:
            return "requester_not_permitted"
        expires = session.scalar(
            text("""
            SELECT expires_at FROM quantumguard.authorizations
            WHERE organization_id = :org AND id = :authorization_id
              AND application_id = :application_id AND repository_id = :repository_id
              AND snapshot = :snapshot AND expires_at = :authorization_expires_at AND revoked_at IS NULL
            FOR SHARE
        """),
            {**job, "org": self.organization_id},
        )
        if expires is None or not session.scalar(
            text("SELECT clock_timestamp() < :expires"), {"expires": expires}
        ):
            return "authorization_inactive"
        return None

    def _finish_attempt(
        self,
        session: Session,
        lease: ScanLease,
        job: RowMapping,
        status: Literal["completed", "partial", "failed", "cancelled"],
        failure_code: str | None = None,
        *,
        evidence_retention: timedelta | None = None,
    ) -> datetime | None:
        attempt = (
            session.execute(
                text("""
            WITH tick AS MATERIALIZED (SELECT clock_timestamp() AS at)
            UPDATE quantumguard.scan_attempts AS attempt
            SET status = :status, finished_at = tick.at, failure_code = :failure_code
            FROM tick
            WHERE attempt.organization_id = :org AND attempt.scan_id = :scan_id AND attempt.id = :attempt_id
              AND attempt.status = 'running' AND attempt.lease_expires_at > tick.at
            RETURNING attempt.finished_at, attempt.number
        """),
                {**self._keys(lease), "status": status, "failure_code": failure_code},
            )
            .mappings()
            .one_or_none()
        )
        if attempt is None:
            return None
        finished_at: datetime = attempt["finished_at"]
        data = {**self._keys(lease), **attempt, "correlation_id": job["correlation_id"]}
        if status == "failed" and failure_code in {
            "runner_unavailable",
            "runner_interrupted",
        }:
            if attempt["number"] < MAX_ATTEMPTS:
                self._requeue(session, data, attempt["number"])
                return finished_at
            failure_code = "attempts_exhausted"
        self._finish_job(
            session,
            data,
            status,
            failure_code,
            evidence_expires_at=finished_at + evidence_retention
            if evidence_retention is not None
            else None,
        )
        if failure_code in {
            "authorization_inactive",
            "requester_not_permitted",
            "snapshot_mismatch",
            "snapshot_unavailable",
        }:
            record_audit(
                session,
                organization_id=self.organization_id,
                actor_id=None,
                correlation_id=job["correlation_id"],
                event="scan.dispatch_denied",
                occurred_at=finished_at,
                outcome="denied",
                resource_id=lease.scan_id,
            )
        return finished_at

    def recover_expired(self, fence: Callable[[ScanLease], bool]) -> int:
        """Recover only attempts the runner has stopped and fenced against late launch.

        The runner callback must be idempotent for an attempt. It runs outside any
        database transaction so a slow runner cannot hold a queue lock.
        """
        with self._transaction() as session:
            cutoff = session.execute(text("SELECT clock_timestamp()")).scalar_one()

        recovered = 0
        cursor: tuple[datetime, UUID] | None = None
        while True:
            leases = self._expired_page(cutoff, cursor)
            for lease in leases:
                if (
                    self._mark_expired(lease)
                    and fence(lease)
                    and self._recover_fenced(lease)
                ):
                    recovered += 1
            if len(leases) < RECOVERY_BATCH_SIZE:
                return recovered
            cursor = (leases[-1].lease_expires_at, leases[-1].attempt_id)

    def _expired_page(
        self, cutoff: datetime, cursor: tuple[datetime, UUID] | None
    ) -> list[ScanLease]:
        previous_expiry, previous_id = cursor or (None, None)
        with self._transaction() as session:
            rows = (
                session.execute(
                    text("""
                SELECT attempt.organization_id, attempt.scan_id, attempt.id AS attempt_id,
                    attempt.number, attempt.claimed_at, attempt.lease_expires_at
                FROM quantumguard.scan_attempts AS attempt
                JOIN quantumguard.scan_jobs AS job
                    ON (job.organization_id, job.id) = (attempt.organization_id, attempt.scan_id)
                WHERE attempt.organization_id = :org AND job.status = 'running'
                  AND attempt.status IN ('running', 'lease_expired')
                  AND attempt.lease_expires_at <= :cutoff
                  AND (CAST(:previous_expiry AS timestamptz) IS NULL OR
                       (attempt.lease_expires_at, attempt.id) > (CAST(:previous_expiry AS timestamptz), :previous_id))
                  AND NOT EXISTS (
                      SELECT 1 FROM quantumguard.scan_attempts AS newer
                      WHERE (newer.organization_id, newer.scan_id) = (attempt.organization_id, attempt.scan_id)
                        AND newer.number > attempt.number
                  )
                ORDER BY attempt.lease_expires_at, attempt.id
                LIMIT :limit
            """),
                    {
                        "org": self.organization_id,
                        "limit": RECOVERY_BATCH_SIZE,
                        "cutoff": cutoff,
                        "previous_expiry": previous_expiry,
                        "previous_id": previous_id,
                    },
                )
                .mappings()
                .all()
            )

        return [ScanLease(**row) for row in rows]

    def _mark_expired(self, lease: ScanLease) -> bool:
        """Serialize with heartbeats before asking the runner to fence the attempt."""
        with self._transaction() as session:
            if self._lock_running_job(session, lease) is None:
                return False
            expired = session.scalar(
                text("""
                WITH tick AS MATERIALIZED (SELECT clock_timestamp() AS at)
                UPDATE quantumguard.scan_attempts AS attempt
                SET status = 'lease_expired', finished_at = tick.at, failure_code = 'lease_expired'
                FROM tick
                WHERE attempt.organization_id = :org AND attempt.scan_id = :scan_id AND attempt.id = :attempt_id
                  AND attempt.status = 'running' AND attempt.lease_expires_at <= tick.at
                RETURNING attempt.id
            """),
                self._keys(lease),
            )
            return (
                expired is not None
                or self._current_expired_number(session, lease) is not None
            )

    def _recover_fenced(self, lease: ScanLease) -> bool:
        with self._transaction() as session:
            job = self._lock_running_job(session, lease)
            if job is None:
                return False
            number = self._current_expired_number(session, lease)
            if number is None:
                return False

            recovered_at = session.execute(
                text("SELECT clock_timestamp()")
            ).scalar_one()
            data = {
                **self._keys(lease),
                "number": number,
                "finished_at": recovered_at,
                "correlation_id": job["correlation_id"],
            }
            if job["cancel_requested_at"] is not None:
                self._finish_job(session, data, "cancelled")
            elif number == MAX_ATTEMPTS:
                self._finish_job(session, data, "failed", "attempts_exhausted")
            else:
                self._requeue(session, data, number)
            record_audit(
                session,
                organization_id=self.organization_id,
                actor_id=None,
                correlation_id=job["correlation_id"],
                event="scan.lease_recovered",
                occurred_at=recovered_at,
                resource_id=lease.attempt_id,
            )
            return True

    def _current_expired_number(self, session: Session, lease: ScanLease) -> int | None:
        row = (
            session.execute(
                text("""
            SELECT id, number, status FROM quantumguard.scan_attempts
            WHERE organization_id = :org AND scan_id = :scan_id
            ORDER BY number DESC LIMIT 1
        """),
                self._keys(lease),
            )
            .mappings()
            .one_or_none()
        )
        if (
            row is not None
            and row["id"] == lease.attempt_id
            and row["status"] == "lease_expired"
        ):
            return int(row["number"])
        return None

    @staticmethod
    def _requeue(session: Session, data: dict[str, object], number: int) -> None:
        session.execute(
            text("""
            UPDATE quantumguard.scan_jobs SET status = 'queued',
                available_at = CAST(:finished_at AS timestamptz) + make_interval(secs => :delay)
            WHERE organization_id = :org AND id = :scan_id
        """),
            {**data, "delay": RETRY_SECONDS[number - 1]},
        )

    @staticmethod
    def _finish_job(
        session: Session,
        data: dict[str, object],
        status: Literal["completed", "partial", "cancelled", "failed"],
        failure_code: str | None = None,
        *,
        evidence_expires_at: datetime | None = None,
    ) -> None:
        terminal = {
            **data,
            "status": status,
            "failure_code": failure_code,
            "evidence_expires_at": evidence_expires_at,
        }
        session.execute(
            text("""
            UPDATE quantumguard.scan_jobs SET status = :status, finished_at = :finished_at, failure_code = :failure_code
            WHERE organization_id = :org AND id = :scan_id
        """),
            terminal,
        )
        session.execute(
            text("""
            INSERT INTO quantumguard.scan_runs
                (organization_id, scan_id, attempt_number, status, finished_at, failure_code, evidence_expires_at)
            VALUES (:org, :scan_id, :number, :status, :finished_at, :failure_code, :evidence_expires_at)
        """),
            terminal,
        )
        session.execute(
            text("""
            INSERT INTO quantumguard.scan_outbox
                (organization_id, event_type, aggregate_id, correlation_id, occurred_at, status)
            VALUES (:org, 'scan.completed', :scan_id, :correlation_id, :finished_at, :status)
        """),
            terminal,
        )

    def _lock_running_job(
        self, session: Session, lease: ScanLease
    ) -> RowMapping | None:
        if lease.organization_id != self.organization_id:
            return None
        return (
            session.execute(
                text("""
            SELECT correlation_id, cancel_requested_at, requested_by, authorization_id, application_id,
                repository_id, snapshot, authorization_expires_at FROM quantumguard.scan_jobs
            WHERE organization_id = :org AND id = :scan_id AND status = 'running'
            FOR UPDATE
        """),
                self._keys(lease),
            )
            .mappings()
            .one_or_none()
        )

    def _keys(self, lease: ScanLease) -> dict[str, UUID]:
        return {
            "org": self.organization_id,
            "scan_id": lease.scan_id,
            "attempt_id": lease.attempt_id,
        }
