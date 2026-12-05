"""Local operator commands for database roles and demo identities."""

import argparse
import os
import sys
from getpass import getpass
from secrets import token_urlsafe
from uuid import UUID, uuid4

import psycopg
from psycopg import sql
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth import Email, hasher
from app.database import Database
from app.evidence_retention import (
    SCAN_RETENTION_ROLE,
    set_audit_retention,
    set_evidence_retention,
)
from app.settings import Settings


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
    for action in ("evidence-retention", "audit-retention"):
        retention = commands.add_parser(action)
        retention.add_argument("organization_id", type=UUID)
        retention.add_argument("days", type=int)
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
            elif args.action in {"evidence-retention", "audit-retention"}:
                configure = (
                    set_evidence_retention
                    if args.action == "evidence-retention"
                    else set_audit_retention
                )
                configure(database, args.organization_id, args.days)
                print(f"Retention for {args.organization_id} set to {args.days} days.")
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
    except (psycopg.Error, SQLAlchemyError, ValidationError, ValueError):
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
