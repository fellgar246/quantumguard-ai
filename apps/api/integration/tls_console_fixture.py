"""Bind B13 loopback observations to disposable B12 browser test jobs."""

import argparse
import json
import os
from uuid import UUID, uuid4

from pydantic import SecretStr
from sqlalchemy import text

from app.database import Database
from app.provision import configure_login, create_user
from app.settings import Settings
from app.tls_evidence import TLSEvidence
from app.tls_worker import run_fixture_job
from integration.browser_scan_fixtures import create_scope
from integration.cbom_console_fixture import FixtureScope

EMAIL = "tls@console.example"
WORKER = "quantumguard_tls_worker"


def bind_fixture(
    owner: Database,
    scope: FixtureScope,
    host: str,
    endpoint: UUID,
    *observations: TLSEvidence,
) -> UUID:
    grant = uuid4()
    keys = {**vars(scope), "host": host, "endpoint": endpoint, "grant": grant}
    with owner.transaction() as session:
        session.execute(
            text("""
            INSERT INTO quantumguard.endpoints (organization_id, application_id, id, host, port)
            VALUES (:org, :app, :endpoint, :host, 8443) ON CONFLICT DO NOTHING
            """),
            keys,
        )
        session.execute(
            text("""
            INSERT INTO quantumguard.authorizations
                (organization_id, application_id, endpoint_id, id, granted_by, granted_at, expires_at)
            VALUES (:org, :app, :endpoint, :grant, :user_id, now(), now() + interval '1 hour')
            """),
            keys,
        )
        for evidence in observations:
            session.execute(
                text("""
                INSERT INTO quantumguard.tls_fixture_scopes (
                    organization_id, id, authorization_id, application_id, endpoint_id, authorization_expires_at,
                    host, port, address, profile_id, trust_bundle_id, policy_revision
                ) SELECT :org, gen_random_uuid(), :grant, :app, :endpoint, expires_at,
                         :host, 8443, '127.0.0.1', :profile, :bundle, 'fixture-loopback-v1'
                FROM quantumguard.authorizations WHERE organization_id = :org AND id = :grant
                """),
                {
                    **keys,
                    "profile": evidence["profile_id"],
                    "bundle": evidence["trust_bundle_id"],
                },
            )
    return grant


def seed(settings: Settings, observations: dict[str, TLSEvidence]) -> None:
    configure_login(settings, WORKER, os.environ["QG_TLS_BROWSER_DB_PASSWORD"])
    owner = Database(settings)
    try:
        with owner.transaction() as session:
            user = create_user(session, EMAIL, os.environ["QG_SCAN_CONSOLE_PASSWORD"])
        alpha = create_scope(owner, user, "TLS Alpha", "Alpha TLS service")
        beta = create_scope(owner, user, "TLS Beta", "Beta TLS service")
        alpha_endpoint, wrong_name_endpoint, beta_endpoint = uuid4(), uuid4(), uuid4()
        alpha_grant = bind_fixture(
            owner,
            alpha,
            "service.test",
            alpha_endpoint,
            observations["classical"],
            observations["hybrid"],
        )
        wrong_ca_grant = bind_fixture(
            owner, alpha, "service.test", alpha_endpoint, observations["wrong_ca"]
        )
        wrong_name_grant = bind_fixture(
            owner,
            alpha,
            "different.test",
            wrong_name_endpoint,
            observations["wrong_name"],
        )
        beta_grant = bind_fixture(
            owner, beta, "service.test", beta_endpoint, observations["classical"]
        )
        print(
            json.dumps(
                {
                    "alpha": {
                        "org": str(alpha.org),
                        "application": str(alpha.app),
                        "endpoint": str(alpha_endpoint),
                        "grant": str(alpha_grant),
                        "wrong_ca_grant": str(wrong_ca_grant),
                        "wrong_name_endpoint": str(wrong_name_endpoint),
                        "wrong_name_grant": str(wrong_name_grant),
                    },
                    "beta": {
                        "org": str(beta.org),
                        "application": str(beta.app),
                        "endpoint": str(beta_endpoint),
                        "grant": str(beta_grant),
                    },
                }
            )
        )
    finally:
        owner.engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("seed")
    publish = commands.add_parser("publish")
    publish.add_argument("organization", type=UUID)
    publish.add_argument("job", type=UUID)
    publish.add_argument(
        "observation", choices=["classical", "hybrid", "wrong_ca", "wrong_name"]
    )
    args = parser.parse_args()
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        parser.error("The TLS browser fixture requires disposable PostgreSQL.")
    observations: dict[str, TLSEvidence] = json.loads(
        os.environ["QG_TLS_BROWSER_EVIDENCE"]
    )
    if args.command == "seed":
        seed(settings, observations)
        return
    worker = Database(
        settings.model_copy(
            update={
                "db_user": WORKER,
                "db_password": SecretStr(os.environ["QG_TLS_BROWSER_DB_PASSWORD"]),
            }
        )
    )
    try:
        if not run_fixture_job(
            worker, args.organization, args.job, lambda: observations[args.observation]
        ):
            raise SystemExit("The requested fixture job was not available.")
    finally:
        worker.engine.dispose()


if __name__ == "__main__":
    main()
