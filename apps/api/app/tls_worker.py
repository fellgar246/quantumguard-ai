"""Run one authorized TLS lab job and atomically publish its terminal attempt."""

import argparse
import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import RowMapping, text
from sqlalchemy.orm import Session

from app.access import context_value
from app.database import Database
from app.settings import Settings
from app.tls_evidence import TLSEvidence, valid_fixture_evidence
from app.tls_executor import TLSDenial, TLSFailure, TLSResult, execute_isolated_tls

TLSAttemptStatus = Literal["completed", "blocked", "failed"]


def authorization_failure(
    session: Session,
    job: RowMapping,
    organization_id: UUID,
    *,
    lock: bool,
) -> TLSDenial | None:
    requester_sql = """
        SELECT role FROM quantumguard.memberships
        WHERE organization_id = :org AND user_id = :requested_by AND active
    """
    role = session.scalar(
        text(requester_sql + (" FOR SHARE" if lock else "")),
        {
            "org": organization_id,
            "requested_by": job["requested_by"],
        },
    )
    if role not in {"admin", "analyst"}:
        return "requester_not_permitted"

    authorization_sql = """
        SELECT grant_row.revoked_at, grant_row.expires_at,
               endpoint.host, endpoint.port
        FROM quantumguard.authorizations AS grant_row
        JOIN quantumguard.endpoints AS endpoint
          ON (endpoint.organization_id, endpoint.application_id, endpoint.id)
           = (grant_row.organization_id, grant_row.application_id, grant_row.endpoint_id)
        WHERE grant_row.organization_id = :org AND grant_row.id = :authorization_id
          AND grant_row.application_id = :application_id AND grant_row.endpoint_id = :endpoint_id
    """
    authorization = (
        session.execute(
            text(
                authorization_sql
                + (" FOR SHARE OF grant_row, endpoint" if lock else "")
            ),
            {**job, "org": organization_id},
        )
        .mappings()
        .one_or_none()
    )
    if (
        authorization is None
        or authorization["revoked_at"] is not None
        or not session.scalar(
            text("SELECT clock_timestamp() < :expires"),
            {"expires": authorization["expires_at"]},
        )
    ):
        return "authorization_inactive"
    if (
        authorization["expires_at"] != job["authorization_expires_at"]
        or authorization["host"] != job["host"]
        or authorization["port"] != job["port"]
        or job["address"] != "127.0.0.1"
        or job["policy_revision"] != "fixture-loopback-v1"
    ):
        return "scope_mismatch"
    return None


def run_fixture_job(
    database: Database,
    organization_id: UUID,
    job_id: UUID,
    read_fixture: Callable[[], TLSEvidence],
) -> bool:
    """Read trusted local fixture data and publish a terminal attempt in one transaction."""
    return _run_job(database, organization_id, job_id, lambda _: read_fixture())


def run_tls_job(
    database: Database, organization_id: UUID, job_id: UUID, socket_path: Path
) -> bool:
    def execute(job: RowMapping) -> TLSResult:
        @contextmanager
        def authorize_dial() -> Iterator[TLSDenial | None]:
            # This transaction ends after the dial so revocations can commit during the handshake.
            with database.transaction() as session:
                session.execute(text("SET LOCAL lock_timeout = '3s'"))
                context_value(session, "organization", organization_id)
                yield authorization_failure(session, job, organization_id, lock=True)

        return execute_isolated_tls(
            socket_path,
            {
                "host": job["host"],
                "port": job["port"],
                "address": job["address"],
                "profile_id": job["profile_id"],
                "trust_bundle_id": job["trust_bundle_id"],
                "authorization_expires_at": job["authorization_expires_at"].isoformat(),
            },
            authorize_dial,
        )

    return _run_job(database, organization_id, job_id, execute)


def _run_job(
    database: Database,
    organization_id: UUID,
    job_id: UUID,
    execute: Callable[[RowMapping], TLSResult],
) -> bool:
    with database.transaction() as session:
        session.execute(text("SET LOCAL lock_timeout = '3s'"))
        session.execute(text("SET LOCAL idle_in_transaction_session_timeout = '10s'"))
        context_value(session, "organization", organization_id)
        keys = {"org": organization_id, "job": job_id}

        locked = session.scalar(
            text("""
            SELECT id FROM quantumguard.tls_jobs
            WHERE organization_id = :org AND id = :job FOR UPDATE SKIP LOCKED
        """),
            keys,
        )
        if locked is None:
            return False
        # Take a fresh snapshot after locking so an already published attempt cannot be replayed.
        job = (
            session.execute(
                text("""
            SELECT job.requested_by, scope.authorization_id, scope.application_id, scope.endpoint_id,
                   scope.authorization_expires_at, scope.host, scope.port, host(scope.address) AS address,
                   scope.profile_id, scope.trust_bundle_id, scope.policy_revision,
                   clock_timestamp() AS started_at
            FROM quantumguard.tls_jobs AS job
            JOIN quantumguard.tls_fixture_scopes AS scope
              ON (scope.organization_id, scope.id) = (job.organization_id, job.scope_id)
            WHERE job.organization_id = :org AND job.id = :job
              AND NOT EXISTS (
                SELECT 1 FROM quantumguard.tls_attempts AS attempt
                WHERE (attempt.organization_id, attempt.job_id) = (job.organization_id, job.id)
              )
            FOR SHARE OF scope
        """),
                keys,
            )
            .mappings()
            .one_or_none()
        )
        if job is None:
            return False

        evidence = None
        failure: TLSFailure | None = authorization_failure(
            session, job, organization_id, lock=False
        )
        status: TLSAttemptStatus = "blocked"
        if failure is None:
            result = execute(job)
            failure = authorization_failure(session, job, organization_id, lock=True)
            if failure is None:
                if isinstance(result, str):
                    failure = result
                    if failure in {"invalid_tls_evidence", "tls_executor_unavailable"}:
                        status = "failed"
                elif valid_fixture_evidence(
                    result,
                    profile=job["profile_id"],
                    trust_bundle=job["trust_bundle_id"],
                ):
                    status, evidence = (
                        "completed",
                        json.dumps(result, separators=(",", ":")),
                    )
                else:
                    status, failure = "failed", "invalid_tls_evidence"

        session.execute(
            text("""
            INSERT INTO quantumguard.tls_attempts
                (organization_id, job_id, id, status, started_at, finished_at, failure_code, evidence)
            VALUES (:org, :job, :attempt, :status, :started, clock_timestamp(), :failure, CAST(:evidence AS jsonb))
        """),
            {
                **keys,
                "attempt": uuid4(),
                "status": status,
                "started": job["started_at"],
                "failure": failure,
                "evidence": evidence,
            },
        )
        return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one approved TLS lab job.")
    parser.add_argument("organization_id", type=UUID)
    parser.add_argument("job_id", type=UUID)
    parser.add_argument("--socket", type=Path, required=True)
    args = parser.parse_args()
    settings = Settings.from_env()
    if settings.db_user != "quantumguard_tls_worker":
        parser.error("The TLS executor worker requires its dedicated database role.")
    database = Database(settings)
    try:
        if not run_tls_job(database, args.organization_id, args.job_id, args.socket):
            raise SystemExit(
                "No queued TLS job was available in the selected organization."
            )
    finally:
        database.engine.dispose()


if __name__ == "__main__":
    main()
