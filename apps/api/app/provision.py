"""Local operator commands for database roles and demo identities."""

import argparse
import os
import sys
from getpass import getpass
from pathlib import Path
from secrets import token_urlsafe
from uuid import UUID, uuid4

import psycopg
from psycopg import sql
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.access import context_value, record_audit
from app.auth import Email, hasher
from app.database import Database
from app.evidence_retention import (
    MAX_RETENTION_DAYS,
    SCAN_RETENTION_ROLE,
    set_artifact_retention,
    set_audit_retention,
    set_evidence_retention,
)
from app.risk.catalog import load_catalog
from app.risk.policy_store import register_catalog
from app.settings import Settings


def configure_cbom_export(
    database: Database, organization_id: UUID, application_id: UUID, repository_id: UUID, user_id: UUID,
    days: int | None,
) -> None:
    if days is not None and not 1 <= days <= MAX_RETENTION_DAYS:
        raise ValueError("Export grant duration must be between 1 and 32767 days.")
    scope = {"org": organization_id, "application": application_id, "repository": repository_id, "user_id": user_id}
    with database.transaction() as session:
        context_value(session, "organization", organization_id)
        if days is None:
            changed = session.scalar(text("""
                DELETE FROM quantumguard.cbom_export_grants
                WHERE (organization_id, application_id, repository_id, user_id)
                    = (:org, :application, :repository, :user_id) RETURNING user_id
                """), scope)
            event = "cbom.export_revoked"
        else:
            changed = session.scalar(text("""
                INSERT INTO quantumguard.cbom_export_grants
                    (organization_id, application_id, repository_id, user_id, expires_at)
                SELECT repo.organization_id, repo.application_id, repo.id, member.user_id,
                    statement_timestamp() + make_interval(hours => :days * 24)
                FROM quantumguard.repositories AS repo
                JOIN quantumguard.memberships AS member ON member.organization_id = repo.organization_id
                WHERE (repo.organization_id, repo.application_id, repo.id) = (:org, :application, :repository)
                    AND member.user_id = :user_id AND member.active AND member.role IN ('admin', 'analyst')
                ON CONFLICT (organization_id, application_id, repository_id, user_id)
                    DO UPDATE SET expires_at = EXCLUDED.expires_at RETURNING user_id
                """), {**scope, "days": days})
            if changed is None:
                raise ValueError("Select a repository and an active administrator or analyst in its organization.")
            event = "cbom.export_granted"
        if changed is not None:
            record_audit(
                session, organization_id=organization_id, actor_id=None, correlation_id=uuid4(),
                event=event, occurred_at=session.execute(text("SELECT statement_timestamp()")).scalar_one(),
                resource_id=repository_id,
            )


def configure_runtime(settings: Settings) -> None:
    password = os.environ.get("QG_RUNTIME_DB_PASSWORD", "quantumguard-runtime-local")
    configure_login(settings, "quantumguard_api", password)


def configure_scan_worker(settings: Settings) -> None:
    password = os.environ.get("QG_SCAN_WORKER_DB_PASSWORD", "")
    runtime_password = os.environ.get(
        "QG_RUNTIME_DB_PASSWORD", "quantumguard-runtime-local"
    )
    if password == runtime_password:
        raise ValueError("Set a separate database password for the scan worker role.")
    configure_login(settings, "quantumguard_scan_worker", password)


def configure_scan_retention(settings: Settings) -> None:
    password = os.environ.get("QG_SCAN_RETENTION_DB_PASSWORD", "")
    if password in (
        os.environ.get("QG_RUNTIME_DB_PASSWORD", "quantumguard-runtime-local"),
        os.environ.get("QG_SCAN_WORKER_DB_PASSWORD", ""),
    ):
        raise ValueError(
            "Set a separate database password for the scan retention role."
        )
    configure_login(settings, SCAN_RETENTION_ROLE, password)


def configure_login(settings: Settings, role: str, password: str) -> None:
    if not password or password == settings.db_password.get_secret_value():
        raise ValueError("Set a separate password for the database service role.")
    with psycopg.connect(
        host=settings.db_host,
        port=settings.db_port,
        dbname=settings.db_name,
        user=settings.db_user,
        password=settings.db_password.get_secret_value(),
        connect_timeout=2,
    ) as connection:
        connection.execute(
            sql.SQL("""
            ALTER ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                NOREPLICATION NOINHERIT NOBYPASSRLS PASSWORD {}
        """).format(sql.Identifier(role), sql.Literal(password))
        )


def create_user(session: Session, email: str, password: str) -> UUID:
    user_id = uuid4()
    session.execute(
        text("""
        INSERT INTO quantumguard.users (id, email, password_hash) VALUES (:id, :email, :hash)
    """),
        {"id": user_id, "email": email, "hash": hasher.hash(password)},
    )
    return user_id


def create_organization(session: Session, name: str, admin: UUID) -> UUID:
    organization_id = uuid4()
    session.execute(
        text("INSERT INTO quantumguard.organizations (id, name) VALUES (:id, :name)"),
        {
            "id": organization_id,
            "name": name,
        },
    )
    session.execute(
        text("""
        INSERT INTO quantumguard.memberships (organization_id, user_id, role) VALUES (:org, :user, 'admin')
    """),
        {"org": organization_id, "user": admin},
    )
    return organization_id


def seed_demo(database: Database) -> None:
    email = "admin@demo.example"
    viewer_email = "viewer@demo.example"
    admin_secret, viewer_secret = token_urlsafe(24), token_urlsafe(24)
    with database.transaction() as session:
        admin = create_user(session, email, admin_secret)
        viewer = create_user(session, viewer_email, viewer_secret)
        for name, application in (
            ("Demo Alpha", "Alpha Ledger"),
            ("Demo Beta", "Beta Gateway"),
        ):
            organization = create_organization(session, name, admin)
            session.execute(
                text("""
                INSERT INTO quantumguard.applications
                    (organization_id, id, name, owner, environment, criticality, sensitivity, confidentiality_until)
                VALUES (:org, :id, :name, 'Demo Team', 'lab', 'medium', 'internal', DATE '2035-01-01')
            """),
                {"org": organization, "id": uuid4(), "name": application},
            )
            if name == "Demo Alpha":
                session.execute(
                    text("""
                    INSERT INTO quantumguard.memberships (organization_id, user_id, role) VALUES (:org, :user, 'viewer')
                """),
                    {"org": organization, "user": viewer},
                )
    print(f"Disposable local demo admin {email}: {admin_secret}")
    print(f"Disposable local demo viewer {viewer_email}: {viewer_secret}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("runtime")
    commands.add_parser("scan-worker")
    commands.add_parser("scan-retention")
    catalogs = commands.add_parser("risk-catalog")
    catalogs.add_argument("path", type=Path)
    retention_commands = {
        "evidence-retention": set_evidence_retention,
        "audit-retention": set_audit_retention,
        "artifact-retention": set_artifact_retention,
    }
    for action in retention_commands:
        retention = commands.add_parser(action)
        retention.add_argument("organization_id", type=UUID)
        retention.add_argument("days", type=int)
    for action in ("cbom-export-grant", "cbom-export-revoke"):
        export = commands.add_parser(action)
        for field in ("organization_id", "application_id", "repository_id", "user_id"):
            export.add_argument(field, type=UUID)
        if action == "cbom-export-grant":
            export.add_argument("days", type=int)
    commands.add_parser("demo")
    admin = commands.add_parser("admin")
    admin.add_argument("organization")
    admin.add_argument("email")
    args = parser.parse_args()
    database = None
    try:
        settings = Settings.from_env()
        if args.action == "runtime":
            configure_runtime(settings)
        elif args.action == "scan-worker":
            configure_scan_worker(settings)
        elif args.action == "scan-retention":
            configure_scan_retention(settings)
        else:
            database = Database(settings)
            if args.action == "demo":
                seed_demo(database)
            elif args.action == "risk-catalog":
                catalog = load_catalog(args.path)
                print(f"Registered risk catalog {catalog.version} ({register_catalog(database, catalog)}).")
            elif args.action in retention_commands:
                retention_commands[args.action](database, args.organization_id, args.days)
                print(f"Retention for {args.organization_id} set to {args.days} days.")
            elif args.action in {"cbom-export-grant", "cbom-export-revoke"}:
                configure_cbom_export(
                    database, args.organization_id, args.application_id, args.repository_id,
                    args.user_id, getattr(args, "days", None),
                )
                print("CBOM export grant updated.")
            else:
                name = args.organization.strip()
                email = TypeAdapter(Email).validate_python(args.email)
                password = getpass("New local password: ")
                if (
                    not 1 <= len(name) <= 120
                    or not 12 <= len(password) <= 256
                    or password != getpass("Confirm password: ")
                ):
                    raise ValueError(
                        "Invalid organization name or password confirmation."
                    )
                with database.transaction() as session:
                    create_organization(
                        session, name, create_user(session, email, password)
                    )
    except (OSError, psycopg.Error, SQLAlchemyError, ValidationError, ValueError):
        print(
            "Local provisioning failed. Check database settings, existing records and input.",
            file=sys.stderr,
        )
        return 1
    finally:
        if database is not None:
            database.engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
