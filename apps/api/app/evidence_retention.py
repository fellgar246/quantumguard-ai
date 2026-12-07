"""Manage retention and purge expired data for one organization."""

import argparse
import sys
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.sql.elements import TextClause

from app.access import context_value
from app.database import Database
from app.settings import Settings

SCAN_RETENTION_ROLE = "quantumguard_scan_retention"
MAX_RETENTION_DAYS = 32767
PURGE_BATCH_SIZE = 25
REPORT_PURGE = text("""
    WITH due AS (
        SELECT report.organization_id, report.scan_id
        FROM quantumguard.scan_reports AS report
        JOIN quantumguard.scan_runs AS run
            ON (run.organization_id, run.scan_id) = (report.organization_id, report.scan_id)
        WHERE report.organization_id = :org
          AND report.expires_at <= :cutoff AND run.evidence_expires_at <= :cutoff
        ORDER BY report.expires_at, report.scan_id
        LIMIT :batch_size FOR UPDATE OF report SKIP LOCKED
    ), removed AS (
        DELETE FROM quantumguard.scan_reports AS report USING due
        WHERE (report.organization_id, report.scan_id) = (due.organization_id, due.scan_id)
        RETURNING 1
    )
    SELECT count(*) FROM removed
    """)
AUDIT_PURGE = text("""
    WITH due AS (
        SELECT id FROM quantumguard.audit_events WHERE organization_id = :org AND expires_at <= :cutoff
        ORDER BY expires_at, id LIMIT :batch_size FOR UPDATE SKIP LOCKED
    ), removed AS (
        DELETE FROM quantumguard.audit_events AS event USING due
        WHERE event.organization_id = :org AND event.id = due.id RETURNING 1
    )
    SELECT count(*) FROM removed
    """)
CBOM_PAYLOAD_PURGE = text("""
    WITH due AS (
        SELECT payload.organization_id, payload.version_id FROM quantumguard.cbom_payloads AS payload
        JOIN quantumguard.cbom_versions AS version
            ON (version.organization_id, version.id) = (payload.organization_id, payload.version_id)
        WHERE payload.organization_id = :org AND version.expires_at <= :cutoff
        ORDER BY version.expires_at, payload.version_id LIMIT :batch_size FOR UPDATE OF payload SKIP LOCKED
    ), removed AS (
        DELETE FROM quantumguard.cbom_payloads AS payload USING due
        WHERE (payload.organization_id, payload.version_id) = (due.organization_id, due.version_id)
        RETURNING 1
    )
    SELECT count(*) FROM removed
    """)
CBOM_MARKER_PURGE = text("""
    WITH due AS (
        SELECT version.organization_id, version.id FROM quantumguard.cbom_versions AS version
        WHERE version.organization_id = :org AND version.marker_expires_at <= :cutoff
          AND NOT EXISTS (SELECT 1 FROM quantumguard.cbom_payloads AS payload
              WHERE (payload.organization_id, payload.version_id) = (version.organization_id, version.id))
          AND NOT EXISTS (SELECT 1 FROM quantumguard.cbom_sources AS source
              WHERE (source.organization_id, source.version_id) = (version.organization_id, version.id)
                AND source.evidence_expires_at > :cutoff)
        ORDER BY version.marker_expires_at, version.id LIMIT :batch_size FOR UPDATE OF version SKIP LOCKED
    ), removed AS (
        DELETE FROM quantumguard.cbom_versions AS version USING due
        WHERE (version.organization_id, version.id) = (due.organization_id, due.id)
        RETURNING 1
    )
    SELECT count(*) FROM removed
    """)


def set_evidence_retention(
    database: Database, organization_id: UUID, days: int
) -> None:
    set_retention(
        database,
        organization_id,
        days,
        text("""
        UPDATE quantumguard.organizations SET evidence_retention_days = :days
        WHERE id = :org RETURNING id
        """),
    )


def set_audit_retention(database: Database, organization_id: UUID, days: int) -> None:
    set_retention(
        database,
        organization_id,
        days,
        text("""
        UPDATE quantumguard.organizations SET audit_retention_days = :days
        WHERE id = :org RETURNING id
        """),
    )


def set_artifact_retention(database: Database, organization_id: UUID, days: int) -> None:
    set_retention(
        database,
        organization_id,
        days,
        text("""
        UPDATE quantumguard.organizations SET artifact_retention_days = :days
        WHERE id = :org RETURNING id
        """),
    )


def set_retention(
    database: Database, organization_id: UUID, days: int, command: TextClause
) -> None:
    if not 0 <= days <= MAX_RETENTION_DAYS:
        raise ValueError("Retention days must be between 0 and 32767.")
    with database.transaction() as session:
        configured = session.scalar(command, {"org": organization_id, "days": days})
        if configured is None:
            raise ValueError("The organization was not found.")


def purge_expired_evidence(database: Database, organization_id: UUID) -> int:
    """Delete due reports in bounded transactions, preserving their run records."""
    return purge_expired(database, organization_id, REPORT_PURGE)


def purge_expired_audit(database: Database, organization_id: UUID) -> int:
    return purge_expired(database, organization_id, AUDIT_PURGE)


def purge_expired_cboms(database: Database, organization_id: UUID) -> tuple[int, int]:
    payloads = purge_expired(database, organization_id, CBOM_PAYLOAD_PURGE)
    markers = purge_expired(database, organization_id, CBOM_MARKER_PURGE)
    return payloads, markers


def purge_expired(
    database: Database, organization_id: UUID, command: TextClause
) -> int:
    with database.transaction() as session:
        cutoff = session.execute(text("SELECT clock_timestamp()")).scalar_one()

    purged = 0
    while True:
        with database.transaction() as session:
            session.execute(text("SET LOCAL lock_timeout = '3s'"))
            context_value(session, "organization", organization_id)
            deleted = session.execute(
                command,
                {
                    "org": organization_id,
                    "cutoff": cutoff,
                    "batch_size": PURGE_BATCH_SIZE,
                },
            ).scalar_one()
        if deleted == 0:
            return purged
        purged += deleted


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("organization_id", type=UUID)
    kind = parser.add_mutually_exclusive_group()
    kind.add_argument(
        "--audit", action="store_true", help="Purge expired audit events."
    )
    kind.add_argument("--cbom", action="store_true", help="Purge expired CBOM payloads and version markers.")
    args = parser.parse_args()
    database = None
    try:
        settings = Settings.from_env()
        if settings.db_user != SCAN_RETENTION_ROLE:
            parser.error(f"QG_DB_USER must be {SCAN_RETENTION_ROLE}.")
        database = Database(settings)
        if args.cbom:
            payloads, markers = purge_expired_cboms(database, args.organization_id)
            print(f"Purged {payloads} CBOM payloads and {markers} version markers for organization {args.organization_id}.")
        else:
            operation = purge_expired_audit if args.audit else purge_expired_evidence
            purged = operation(database, args.organization_id)
            records = "audit events" if args.audit else "scan reports"
            print(f"Purged {purged} {records} for organization {args.organization_id}.")
    except (ValueError, SQLAlchemyError):
        print(
            "Retention purge failed. Check the retention role and database configuration.",
            file=sys.stderr,
        )
        return 1
    finally:
        if database is not None:
            database.engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
