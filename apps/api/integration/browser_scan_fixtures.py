"""Create scoped, synthetic scan results in browser tests."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import Principal, context_value
from app.database import Database
from app.provision import create_organization
from app.scan_jobs import enqueue_scan
from app.scan_worker import ScanWorker
from app.scanner_contract import ScannerReportV13
from integration.cbom_console_fixture import FixtureScope


def create_scope(
    database: Database, user: UUID, organization: str, name: str
) -> FixtureScope:
    with database.transaction() as session:
        return create_fixture_application(
            session, user, create_organization(session, organization, user), name
        )


def create_fixture_application(
    session: Session, user: UUID, organization: UUID, name: str
) -> FixtureScope:
    scope = FixtureScope(organization, user, uuid4(), uuid4())
    session.execute(
        text("""
            INSERT INTO quantumguard.applications
                (organization_id, id, name, owner, environment, criticality, sensitivity, confidentiality_until)
            VALUES (:org, :app, :name, 'Fixture team', 'lab', 'high', 'internal', DATE '2035-01-01')
            """),
        {**vars(scope), "name": name},
    )
    session.execute(
        text("""
            INSERT INTO quantumguard.repositories (organization_id, application_id, id, name)
            VALUES (:org, :app, :repo, 'Fixture repository')
            """),
        vars(scope),
    )
    return scope


def publish_scan(
    owner: Database,
    runtime: Database,
    worker: ScanWorker,
    scope: FixtureScope,
    report: ScannerReportV13,
) -> UUID:
    snapshot = report.snapshot_id
    grant = uuid4()
    with owner.transaction() as session:
        session.execute(
            text("""
            INSERT INTO quantumguard.authorizations
                (organization_id, application_id, repository_id, id, snapshot, granted_by, granted_at, expires_at)
            VALUES (:org, :app, :repo, :grant, :snapshot, :user_id, now(), now() + interval '1 hour')
            """),
            {**vars(scope), "grant": grant, "snapshot": snapshot},
        )
    principal = Principal(
        scope.org,
        scope.user_id,
        "admin",
        "fixture",
        "fixture",
        datetime.now(UTC) + timedelta(hours=1),
    )
    with runtime.transaction() as session:
        context_value(session, "organization", scope.org)
        context_value(session, "user", scope.user_id)
        scan_id = enqueue_scan(
            session,
            principal,
            authorization_id=grant,
            idempotency_key=str(uuid4()),
            correlation_id=uuid4(),
        ).scan_id
    lease = worker.claim_next()
    if lease is None or lease.scan_id != scan_id:
        raise RuntimeError("The console fixture scan could not be claimed.")
    authorized = worker.snapshot_scope(lease)
    if authorized is None or not worker.start_dispatch(lease, authorized, lambda: None):
        raise RuntimeError("The console fixture scan was not authorized.")
    if not worker.finish_dispatch(lease, report):
        raise RuntimeError("The console fixture report could not be published.")
    return scan_id
