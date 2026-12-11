"""Seed approved lab plans for the disposable remediation browser test."""

import json
import os
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text

from app.agents.compatibility import (
    install_compatibility_matrix,
    load_compatibility_matrix,
)
from app.database import Database
from app.integrations.quota import configure_quota
from app.knowledge.retrieval import activate_index, build_index
from app.knowledge.store import activate_source, register_source
from app.main import create_app
from app.migration_plans.safety import load_validation_policy
from app.migration_plans.store import save_revision
from app.provision import (
    configure_runtime,
    configure_scan_worker,
    create_user,
)
from app.remediations.lab import read_lab
from app.settings import Settings
from integration.browser_scan_fixtures import create_scope
from integration.test_agent_checkpoints import agent_request
from integration.test_agent_knowledge import FIXTURES as AGENT_FIXTURES
from integration.test_agent_workflow import QUOTA
from integration.test_remediations import (
    DIGEST_SOURCE,
    LAB_POLICY,
    REMEDIATION_FIXTURES,
    TEMPLATE,
    complete_scans,
    digest_plan,
    digest_source,
    observation,
)

OPERATOR_EMAIL = "operator@remediation.example"
APPROVER_EMAIL = "approver@remediation.example"
VIEWER_EMAIL = "viewer@remediation.example"
WORKSPACE = "Remediation Lab"


def sign_in(
    client: TestClient, settings: Settings, email: str, password: str, org: UUID
) -> dict[str, str]:
    login = client.post(
        "/api/v1/auth/login",
        headers={"origin": settings.browser_origin, "x-qg-login": "1"},
        json={"email": email, "password": password},
    )
    login.raise_for_status()
    signed_in = login.json()
    headers = {
        "origin": settings.browser_origin,
        "x-qg-workspace": signed_in["active"]["organization_id"],
        "x-qg-csrf": signed_in["csrf_token"],
    }
    if headers["x-qg-workspace"] != str(org):
        selection = client.post(
            "/api/v1/auth/workspace",
            headers=headers,
            json={"organization_id": str(org)},
        )
        selection.raise_for_status()
        headers["x-qg-workspace"] = str(org)
        headers["x-qg-csrf"] = selection.json()["csrf_token"]
    return headers


def seed(owner: Database, settings: Settings) -> dict[str, str]:
    password = os.environ["QG_COPILOT_PASSWORD"]
    lab_root = settings.remediation_lab_root
    if lab_root is None:
        raise ValueError("The remediation fixture requires QG_REMEDIATION_LAB_ROOT.")
    base = read_lab(lab_root, TEMPLATE.fixture).snapshot()
    with owner.transaction() as session:
        operator = create_user(session, OPERATOR_EMAIL, password)
    scope = create_scope(owner, operator, WORKSPACE, "Synthetic lab application")
    grant = uuid4()
    with owner.transaction() as session:
        for email, role, secret in (
            (APPROVER_EMAIL, "admin", password),
            (VIEWER_EMAIL, "viewer", os.environ["QG_COPILOT_VIEWER_PASSWORD"]),
        ):
            session.execute(
                text("""
                    INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                    VALUES (:org, :user, :role)
                """),
                {
                    "org": scope.org,
                    "user": create_user(session, email, secret),
                    "role": role,
                },
            )
        session.execute(
            text("""
                INSERT INTO quantumguard.authorizations
                    (organization_id, application_id, id, repository_id, snapshot,
                     granted_by, granted_at, expires_at)
                VALUES (:org, :app, :grant, :repo, :snapshot, :user, now(),
                    now() + interval '7 days')
            """),
            {
                "org": scope.org,
                "app": scope.app,
                "grant": grant,
                "repo": scope.repo,
                "snapshot": base,
                "user": operator,
            },
        )
    manifest = digest_source()
    snapshot = REMEDIATION_FIXTURES / "digest-guidance-v1.txt"
    register_source(owner, manifest, DIGEST_SOURCE, "1.0", snapshot)
    activate_source(owner, manifest, DIGEST_SOURCE, "1.0")
    index = build_index(owner, scope.org)
    activate_index(owner, scope.org, index.index_id)
    matrix = load_compatibility_matrix(AGENT_FIXTURES / "compatibility-matrix.v1.json")
    install_compatibility_matrix(owner, scope.org, matrix)
    configure_quota(owner, None, QUOTA)
    configure_quota(owner, scope.org, QUOTA)
    policy = load_validation_policy(LAB_POLICY)
    runtime = settings.model_copy(
        update={
            "db_user": "quantumguard_api",
            "db_password": SecretStr(os.environ["QG_RUNTIME_DB_PASSWORD"]),
            "migration_plan_policy_file": LAB_POLICY,
        }
    )
    worker = Database(
        settings.model_copy(
            update={
                "db_user": "quantumguard_scan_worker",
                "db_password": SecretStr(os.environ["QG_SCAN_WORKER_DB_PASSWORD"]),
            }
        )
    )
    application = create_app(runtime)
    seeded: dict[str, str] = {"baseSnapshot": base}
    try:
        with TestClient(application) as client, TestClient(application) as reviewer:
            headers = sign_in(client, runtime, OPERATOR_EMAIL, password, scope.org)
            reviewer_headers = sign_in(
                reviewer, runtime, APPROVER_EMAIL, password, scope.org
            )
            for key in ("labApprovalId", "reassessApprovalId"):
                content = digest_plan(
                    agent_request(client, headers),
                    organization_id=scope.org,
                    application_id=scope.app,
                    repository_id=scope.repo,
                    base=base,
                    policy=policy,
                    matrix_version=matrix.version,
                )
                sealed = save_revision(agent_request(client, headers), content)
                path = f"/api/v1/migration-plans/{content.plan_id}"
                bound = {"revision": 1, "plan_hash": sealed.plan_hash}
                validated = client.post(path + "/validate", headers=headers, json=bound)
                validated.raise_for_status()
                if validated.json()["report"]["status"] != "validated":
                    raise RuntimeError("The lab fixture plan did not validate.")
                requested = client.post(
                    path + "/approval-requests",
                    headers=headers,
                    json=bound | {"reason": "Synthetic lab fixture ready for review."},
                )
                requested.raise_for_status()
                approval = requested.json()
                decided = reviewer.post(
                    f"/api/v1/approvals/{approval['id']}/decision",
                    headers=reviewer_headers,
                    json={
                        "outcome": "approved",
                        "reason": "Template, fixed test and rollback match the lab plan.",
                        "binding_sha256": approval["binding_sha256"],
                    },
                )
                decided.raise_for_status()
                seeded[key] = approval["id"]
            remediation = client.post(
                "/api/v1/remediations",
                headers=headers,
                json={
                    "approval_id": seeded["reassessApprovalId"],
                    "binding_sha256": decided.json()["binding_sha256"],
                },
            )
            remediation.raise_for_status()
            result = remediation.json()["patch"]["result_snapshot"]
            scan = client.post(
                "/api/v1/scans",
                headers=headers | {"Idempotency-Key": "remediation-fixture-base"},
                json={"authorization_id": str(grant)},
            )
            scan.raise_for_status()
            complete_scans(
                worker,
                scope.org,
                {
                    base: [observation("md5", 3), observation("sha-256", 4)],
                    result: [observation("sha-256", 4)],
                },
            )
            ready = client.get(
                f"/api/v1/remediations/{remediation.json()['id']}", headers=headers
            )
            ready.raise_for_status()
            if ready.json()["status"] != "reassessment_ready":
                raise RuntimeError("The reassessment fixture is not ready.")
    finally:
        worker.engine.dispose()
    return seeded


if __name__ == "__main__":
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        raise ValueError("The remediation fixture requires disposable PostgreSQL.")
    configure_runtime(settings)
    configure_scan_worker(settings)
    database = Database(settings)
    try:
        print(json.dumps(seed(database, settings)))
    finally:
        database.engine.dispose()
