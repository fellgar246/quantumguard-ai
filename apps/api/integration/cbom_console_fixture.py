"""Prepare authorized synthetic CBOM versions for the disposable browser suite."""

import argparse
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID, uuid4

from pydantic import SecretStr
from sqlalchemy import text

from app.access import Principal, context_value
from app.cbom_versions import publish_version
from app.database import Database
from app.provision import configure_cbom_export, create_organization
from app.scan_jobs import enqueue_scan
from app.scan_worker import ScanWorker
from app.scanner_contract import FORMAT_NAMES, ScannerReportV13
from app.settings import Settings
from integration.scan_console_fixture import FIXTURE_EMAIL
from integration.test_scan_evidence import (
    ALGORITHM_ASSET,
    CERTIFICATE_ASSET,
    algorithm_observation,
)

ORGANIZATION = "CBOM fixture"
EXPANDED_ASSETS = {
    "aes": "encryption", "chacha20": "encryption", "des": "encryption", "dh": "key_establishment",
    "dsa": "signature", "ecdh": "key_establishment", "ecdsa": "signature", "ed25519": "signature",
    "hmac": "mac", "md5": "hashing", "ml-dsa": "signature", "ml-dsa-44": "signature",
    "ml-dsa-65": "signature", "ml-kem": "key_establishment", "ml-kem-512": "key_establishment",
    "ml-kem-768": "key_establishment", "rsa": "encryption", "sha-1": "hashing", "sha-256": "hashing",
    "sha-512": "hashing", "x25519": "key_establishment",
}


@dataclass(frozen=True)
class FixtureScope:
    org: UUID
    user_id: UUID
    app: UUID
    repo: UUID


def fixture_scope(database: Database, *, create: bool) -> FixtureScope:
    with database.transaction() as session:
        if not create:
            return FixtureScope(**session.execute(text("""
                SELECT org.id AS org, member.user_id, repo.application_id AS app, repo.id AS repo
                FROM quantumguard.organizations AS org
                JOIN quantumguard.repositories AS repo ON repo.organization_id = org.id
                JOIN quantumguard.memberships AS member ON member.organization_id = org.id
                JOIN quantumguard.users AS actor ON actor.id = member.user_id
                WHERE org.name = :name AND actor.email = :email
                """), {"name": ORGANIZATION, "email": FIXTURE_EMAIL}).mappings().one())
        user_id = session.execute(text("SELECT id FROM quantumguard.users WHERE email = :email"),
                                  {"email": FIXTURE_EMAIL}).scalar_one()
        scope = FixtureScope(create_organization(session, ORGANIZATION, user_id), user_id, uuid4(), uuid4())
        session.execute(text("""INSERT INTO quantumguard.applications
            (organization_id, id, name, owner, environment, criticality, sensitivity, confidentiality_until)
            VALUES (:org, :app, 'Synthetic CBOM application', 'Fixture team', 'lab', 'high', 'internal', DATE '2035-01-01')
            """), vars(scope))
        session.execute(text("""INSERT INTO quantumguard.repositories (organization_id, application_id, id, name)
            VALUES (:org, :app, :repo, 'Synthetic CBOM repository')
            """), vars(scope))
        return scope


def report_for(snapshot: str, *, partial: bool, expanded: bool) -> ScannerReportV13:
    analyzed, skipped = (1, 1) if partial else (2, 0)
    counts = {"files_eligible": 2, "files_analyzed": analyzed, "files_skipped": skipped}
    if expanded:
        evidence = [
            {**algorithm_observation(line), "algorithm_id": name, "purpose": purpose,
             "asset_id": "sha256:" + sha256(name.encode()).hexdigest()}
            for line, (name, purpose) in enumerate(EXPANDED_ASSETS.items(), 1)
        ]
    else:
        evidence = [] if partial else [algorithm_observation(1)]
    return ScannerReportV13.model_validate_json(json.dumps({
        "schema_version": "1.3", "scanner_version": "0.4.0", "snapshot_id": snapshot,
        "config_hash": ALGORITHM_ASSET, "registry_version": "1.0.0", "registry_digest": CERTIFICATE_ASSET,
        "started_at": "2025-01-01T00:00:00Z", "duration_ms": 1,
        "status": "partial" if partial else "completed",
        "coverage": {**counts, "bytes_read": 16 * analyzed, "traversal_complete": not partial},
        "language_coverage": [
            {"language": language, **{key: value if language == "go" else 0 for key, value in counts.items()},
             "parse_errors": 0, "parser_failures": 0, "unsupported_files": 0, "limited_files": 0}
            for language in FORMAT_NAMES
        ],
        "warnings": [{"code": "deadline", "count": 1}] if partial else [], "evidence": evidence,
    }))


def seed(database: Database, settings: Settings) -> None:
    scope = fixture_scope(database, create=True)
    runtime = Database(settings.model_copy(update={
        "db_user": "quantumguard_api", "db_password": SecretStr(os.environ["QG_RUNTIME_DB_PASSWORD"]),
    }))
    worker_database = Database(settings.model_copy(update={
        "db_user": "quantumguard_scan_worker", "db_password": SecretStr(os.environ["QG_SCAN_WORKER_DB_PASSWORD"]),
    }))
    worker = ScanWorker(worker_database, scope.org)
    principal = Principal(scope.org, scope.user_id, "admin", "fixture", "fixture", datetime.now(UTC) + timedelta(hours=1))
    version_ids: list[UUID] = []
    try:
        for index in range(12):
            snapshot = "sha256:" + sha256(f"synthetic CBOM snapshot {index}".encode()).hexdigest()
            grant = uuid4()
            with database.transaction() as session:
                session.execute(text("""INSERT INTO quantumguard.authorizations
                    (organization_id, application_id, repository_id, id, snapshot, granted_by, granted_at, expires_at)
                    VALUES (:org, :app, :repo, :grant, :snapshot, :user_id, now(), now() + interval '1 hour')
                    """), {**vars(scope), "grant": grant, "snapshot": snapshot})
            with runtime.transaction() as session:
                context_value(session, "organization", scope.org)
                context_value(session, "user", scope.user_id)
                scan_id = enqueue_scan(session, principal, authorization_id=grant,
                                       idempotency_key=str(uuid4()), correlation_id=uuid4()).scan_id
            lease = worker.claim_next()
            if lease is None or lease.scan_id != scan_id:
                raise RuntimeError("The fixture scan could not be claimed.")
            authorized = worker.snapshot_scope(lease)
            if authorized is None or not worker.start_dispatch(lease, authorized, lambda: None):
                raise RuntimeError("The fixture scan was not authorized.")
            partial = index == 11
            if not worker.finish_dispatch(lease, report_for(snapshot, partial=partial, expanded=index == 10)):
                raise RuntimeError("The fixture report could not be published.")
            if partial:
                print(json.dumps({"pendingScan": str(scan_id), "baseline": str(version_ids[0]),
                                  "newest": str(version_ids[-1]), "application": str(scope.app), "repository": str(scope.repo)}))
            else:
                with runtime.transaction() as session:
                    context_value(session, "organization", scope.org)
                    context_value(session, "user", scope.user_id)
                    version, _ = publish_version(session, scope.org, scan_id)
                    version_ids.append(version.id)
    finally:
        runtime.engine.dispose()
        worker_database.engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("seed", "grant", "expire"))
    parser.add_argument("--version", type=UUID)
    args = parser.parse_args()
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        parser.error("The CBOM fixture requires disposable PostgreSQL.")
    database = Database(settings)
    try:
        if args.action == "seed":
            seed(database, settings)
        else:
            scope = fixture_scope(database, create=False)
            if args.action == "grant":
                configure_cbom_export(database, scope.org, scope.app, scope.repo, scope.user_id, 1)
            else:
                if args.version is None:
                    parser.error("Supply --version for expiry.")
                with database.transaction() as session:
                    session.execute(text("""UPDATE quantumguard.cbom_versions
                        SET published_at = now() - interval '2 days', expires_at = now() - interval '1 day'
                        WHERE organization_id = :org AND id = :version
                        """), {"org": scope.org, "version": args.version})
    finally:
        database.engine.dispose()


if __name__ == "__main__":
    main()
