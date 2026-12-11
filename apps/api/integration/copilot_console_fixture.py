"""Seed synthetic reviews and plans for the disposable Copilot browser test."""

import json
import os
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text

from app.agents.checkpoints import Checkpoint, read_run
from app.agents.compatibility import (
    install_compatibility_matrix,
    load_compatibility_matrix,
)
from app.database import Database
from app.integrations.mock_provider import MockProvider
from app.integrations.provider_contract import (
    ProviderOutcome,
    ProviderRequest,
    ProviderSuccess,
)
from app.integrations.quota import configure_quota
from app.knowledge.retrieval import activate_index, build_index
from app.knowledge.store import activate_source, register_source
from app.main import create_app
from app.migration_plans.safety import ValidationPolicy, load_validation_policy
from app.migration_plans.store import save_revision
from app.provision import (
    configure_runtime,
    configure_scan_worker,
    create_organization,
    create_user,
)
from app.scan_worker import ScanWorker
from app.settings import Settings
from integration.browser_scan_fixtures import create_scope, publish_scan
from integration.cbom_console_fixture import FixtureScope, report_for
from integration.test_agent_checkpoints import agent_request
from integration.test_agent_knowledge import (
    COMPATIBILITY_CALL,
    SEARCH_CALL,
    SOURCE,
    SOURCE_VERSION,
    official_compatibility_fixture,
)
from integration.test_agent_knowledge import (
    FIXTURES as AGENT_FIXTURES,
)
from integration.test_agent_workflow import QUOTA
from integration.test_migration_plan_store import FIXTURES, fixture_plan
from integration.test_scan_jobs import SNAPSHOT

OPERATOR_EMAIL = "reviewer@copilot.example"
VIEWER_EMAIL = "viewer@copilot.example"
APPROVER_EMAILS = ("approver@copilot.example", "second-approver@copilot.example")
POLICY_PATH = FIXTURES / "reviewed-policy.v1.json"
REJECTED_LINK = "https://untrusted.example/closure-marker"


def start_fixture_review(
    client: TestClient,
    headers: dict[str, str],
    scope: FixtureScope,
    scan_id: UUID,
    *,
    library_version: str = "1.2.3",
) -> Checkpoint:
    started = client.post(
        "/api/v1/agent-runs",
        headers=headers | {"idempotency-key": str(uuid4())},
        json={
            "application_id": str(scope.app),
            "scan_id": str(scan_id),
            "search_query": SEARCH_CALL["query"],
            "compatibility": {
                key: value
                for key, value in (
                    COMPATIBILITY_CALL | {"library_version": library_version}
                ).items()
                if key != "name"
            },
        },
    )
    started.raise_for_status()
    return read_run(agent_request(client, headers), run_id=UUID(started.json()["id"]))


def missing_citation_mock(
    mock: MockProvider, request: ProviderRequest
) -> ProviderOutcome:
    response = original_mock(mock, request)
    if not isinstance(response, ProviderSuccess):
        raise TypeError("The fixture did not receive a mock recommendation.")
    (entry,) = response.output.recommendations
    invalid = entry.model_copy(update={"citation_ids": ("sha256:" + "1" * 64,)})
    draft = response.output.model_copy(
        update={
            "summary": f"Untrusted fixture [external marker]({REJECTED_LINK})",
            "recommendations": (invalid,),
        }
    )
    return response.model_copy(update={"output": draft})


original_mock = MockProvider.invoke


def seed_approvals(
    client: TestClient,
    headers: dict[str, str],
    scope: FixtureScope,
    scan_id: UUID,
    policy: ValidationPolicy,
    matrix_version: str,
) -> dict[str, str]:
    """Request approval of three validated plans; supersede the last one."""
    seeded: dict[str, str] = {}
    for key, supersede in (
        ("approvalId", False),
        ("conflictApprovalId", False),
        ("staleApprovalId", True),
    ):
        run = start_fixture_review(client, headers, scope, scan_id)
        content = fixture_plan(
            run,
            policy,
            matrix_version=matrix_version,
            plan_id=uuid4(),
            repository_id=scope.repo,
            snapshot=SNAPSHOT,
        )
        sealed = save_revision(agent_request(client, headers), content)
        path = f"/api/v1/migration-plans/{content.plan_id}"
        bound = {"revision": 1, "plan_hash": sealed.plan_hash}
        validated = client.post(path + "/validate", headers=headers, json=bound)
        validated.raise_for_status()
        if validated.json()["report"]["status"] != "validated":
            raise RuntimeError("The approval fixture plan did not validate.")
        requested = client.post(
            path + "/approval-requests",
            headers=headers,
            json=bound | {"reason": "Synthetic fixture ready for independent review."},
        )
        requested.raise_for_status()
        seeded[key] = requested.json()["id"]
        if key == "approvalId":
            seeded["approvalPlanId"] = str(content.plan_id)
            seeded["approvalPlanHash"] = sealed.plan_hash
        if supersede:
            save_revision(
                agent_request(client, headers),
                content.model_copy(
                    update={
                        "revision": 2,
                        "summary": "A later revision supersedes the requested one.",
                    }
                ),
            )
    return seeded


def seed(owner: Database, settings: Settings) -> dict[str, str]:
    password = os.environ["QG_COPILOT_PASSWORD"]
    with owner.transaction() as session:
        operator = create_user(session, OPERATOR_EMAIL, password)
        viewer = create_user(
            session, VIEWER_EMAIL, os.environ["QG_COPILOT_VIEWER_PASSWORD"]
        )
        create_organization(session, "Copilot Beta", operator)
    alpha = create_scope(
        owner, operator, "Copilot Alpha", "Synthetic migration application"
    )
    with owner.transaction() as session:
        session.execute(
            text("""
                INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                VALUES (:org, :viewer, 'viewer')
            """),
            {"org": alpha.org, "viewer": viewer},
        )
        for email in APPROVER_EMAILS:
            session.execute(
                text("""
                    INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                    VALUES (:org, :user, 'admin')
                """),
                {"org": alpha.org, "user": create_user(session, email, password)},
            )
    manifest, snapshot = official_compatibility_fixture()
    register_source(owner, manifest, SOURCE, SOURCE_VERSION, snapshot)
    activate_source(owner, manifest, SOURCE, SOURCE_VERSION)
    index = build_index(owner, alpha.org)
    activate_index(owner, alpha.org, index.index_id)
    matrix = load_compatibility_matrix(AGENT_FIXTURES / "compatibility-matrix.v1.json")
    install_compatibility_matrix(owner, alpha.org, matrix)
    configure_quota(owner, None, QUOTA)
    configure_quota(owner, alpha.org, QUOTA)
    runtime = settings.model_copy(
        update={
            "db_user": "quantumguard_api",
            "db_password": SecretStr(os.environ["QG_RUNTIME_DB_PASSWORD"]),
            "migration_plan_policy_file": POLICY_PATH,
        }
    )
    runtime_db = Database(runtime)
    worker_db = Database(
        settings.model_copy(
            update={
                "db_user": "quantumguard_scan_worker",
                "db_password": SecretStr(os.environ["QG_SCAN_WORKER_DB_PASSWORD"]),
            }
        )
    )
    try:
        scan_id = publish_scan(
            owner,
            runtime_db,
            ScanWorker(worker_db, alpha.org),
            alpha,
            report_for(SNAPSHOT, partial=False, expanded=False),
        )
    finally:
        runtime_db.engine.dispose()
        worker_db.engine.dispose()
    plan_id = uuid4()
    with TestClient(create_app(runtime)) as client:
        login = client.post(
            "/api/v1/auth/login",
            headers={"origin": runtime.browser_origin, "x-qg-login": "1"},
            json={"email": OPERATOR_EMAIL, "password": password},
        )
        login.raise_for_status()
        signed_in = login.json()
        headers = {
            "origin": runtime.browser_origin,
            "x-qg-workspace": signed_in["active"]["organization_id"],
            "x-qg-csrf": signed_in["csrf_token"],
        }
        if headers["x-qg-workspace"] != str(alpha.org):
            selection = client.post(
                "/api/v1/auth/workspace",
                headers=headers,
                json={"organization_id": str(alpha.org)},
            )
            selection.raise_for_status()
            headers["x-qg-workspace"] = str(alpha.org)
            headers["x-qg-csrf"] = selection.json()["csrf_token"]
        completed = start_fixture_review(client, headers, alpha, scan_id)
        policy = load_validation_policy(POLICY_PATH)
        content = fixture_plan(
            completed,
            policy,
            matrix_version=matrix.version,
            plan_id=plan_id,
            repository_id=alpha.repo,
            snapshot=SNAPSHOT,
        )
        first = save_revision(agent_request(client, headers), content)
        (citation,) = content.citations
        revised = content.model_copy(
            update={
                "revision": 2,
                "summary": "<strong>Review the revised fixture</strong>",
                "citations": (
                    citation.model_copy(
                        update={
                            "canonical_url": "https://untrusted.example/altered-link"
                        }
                    ),
                ),
            }
        )
        latest = save_revision(agent_request(client, headers), revised)
        unsupported_run = start_fixture_review(
            client, headers, alpha, scan_id, library_version="0.9.0"
        )
        unsupported_id = uuid4()
        unsupported = fixture_plan(
            unsupported_run,
            policy,
            matrix_version=matrix.version,
            plan_id=unsupported_id,
            repository_id=alpha.repo,
            snapshot=SNAPSHOT,
        )
        (step,) = unsupported.steps
        (check,) = unsupported.compatibility_checks
        save_revision(
            agent_request(client, headers),
            unsupported.model_copy(
                update={
                    "steps": (
                        step.model_copy(
                            update={
                                "target": step.target.model_copy(
                                    update={"version": "0.9.0"}
                                )
                            }
                        ),
                    ),
                    "compatibility_checks": (
                        check.model_copy(update={"library_version": "0.9.0"}),
                    ),
                    "unknowns": (
                        "Replacement support is unconfirmed for this library version.",
                    ),
                }
            ),
        )
        with patch.object(
            MockProvider, "invoke", autospec=True, side_effect=missing_citation_mock
        ):
            rejected = start_fixture_review(client, headers, alpha, scan_id)
        if (
            rejected.state.abstention_reason != "provider_unavailable"
            or rejected.state.draft is not None
        ):
            raise RuntimeError("The untrusted mock response was not rejected.")
        allowed_reads = (
            "get_application_context",
            "get_crypto_inventory",
            "search_security_documents",
            "check_library_compatibility",
        )
        read_names = tuple(entry.name for entry in rejected.state.evidence)
        if read_names != allowed_reads or rejected.state.counters.tool_calls != len(
            allowed_reads
        ):
            raise RuntimeError(
                "The untrusted mock response changed the fixture read boundary."
            )

        approvals = seed_approvals(
            client, headers, alpha, scan_id, policy, matrix.version
        )
        configure_quota(owner, alpha.org, QUOTA.model_copy(update={"daily_calls": 0}))
        with patch.object(MockProvider, "invoke", autospec=True) as invoke:
            exhausted = start_fixture_review(client, headers, alpha, scan_id)
            invoke.assert_not_called()
        if exhausted.state.abstention_reason != "quota_exhausted":
            raise RuntimeError("The exhausted review was not rejected by its quota.")
    return {
        "planId": str(plan_id),
        "firstHash": first.plan_hash,
        "latestHash": latest.plan_hash,
        "runId": str(completed.state.run_id),
        "unsupportedPlanId": str(unsupported_id),
        "rejectedRunId": str(rejected.state.run_id),
        "exhaustedRunId": str(exhausted.state.run_id),
        **approvals,
    }


if __name__ == "__main__":
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        raise ValueError("The Copilot fixture requires disposable PostgreSQL.")
    configure_runtime(settings)
    configure_scan_worker(settings)
    database = Database(settings)
    try:
        print(json.dumps(seed(database, settings)))
    finally:
        database.engine.dispose()
