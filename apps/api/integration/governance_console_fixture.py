"""Seed disposable PostgreSQL with B25 evaluation runs and B27 audit/usage rows for browser tests."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from sqlalchemy import text

from app.access import context_value, record_audit
from app.database import Database
from app.evaluations.contracts import parse_evaluation_corpus
from app.evaluations.runner import run_evaluation_corpus
from app.evaluations.store import record_evaluation_run
from app.provision import configure_runtime, create_organization, create_user
from app.settings import Settings

OPERATOR_EMAIL = "operator@governance.example"
CORPUS_PATH = Path("/evaluations/datasets/baseline.v1.json")


def main() -> None:
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        raise ValueError("The governance fixture requires disposable PostgreSQL.")
    configure_runtime(settings)
    owner = Database(settings)
    try:
        password = os.environ["QG_COPILOT_PASSWORD"]
        corpus = parse_evaluation_corpus(CORPUS_PATH.read_bytes())
        report = run_evaluation_corpus(corpus, split="all")
        now = datetime.now(UTC)
        corr_chain = uuid4()

        with owner.transaction() as session:
            operator_id = create_user(session, OPERATOR_EMAIL, password)
            org_id = create_organization(session, "Governance Lab", operator_id)
            other_org_id = create_organization(
                session, "Z Other governance workspace", operator_id
            )

            run_id = record_evaluation_run(
                session,
                organization_id=org_id,
                actor_id=operator_id,
                report=report,
                recorded_at=now - timedelta(minutes=5),
            )

            context_value(session, "organization", org_id)
            record_audit(
                session,
                organization_id=org_id,
                actor_id=operator_id,
                correlation_id=corr_chain,
                event="scan.completed",
                outcome="success",
                occurred_at=now - timedelta(minutes=2),
            )
            record_audit(
                session,
                organization_id=org_id,
                actor_id=operator_id,
                correlation_id=uuid4(),
                event="access.denied",
                outcome="denied",
                occurred_at=now - timedelta(minutes=1),
            )

            session.execute(
                text("""
                    INSERT INTO quantumguard.provider_quota_policies
                        (organization_id, daily_calls, daily_tokens, monthly_cost_microusd)
                    VALUES (:org, 100, 200000, 10000000)
                """),
                {"org": org_id},
            )
            session.execute(
                text("""
                    INSERT INTO quantumguard.provider_invocations (
                        organization_id, request_id, provider, model_id, reserved_at,
                        reserved_input_tokens, reserved_output_tokens, reserved_cost_microusd,
                        settled_at, usage_kind, input_tokens, output_tokens, estimated_cost_microusd
                    ) VALUES (
                        :org, :req, 'mock', 'quantumguard.migration-review.v1', :ts,
                        1000, 500, 0, :ts, 'simulated', 900, 250, 0
                    )
                """),
                {"org": org_id, "req": uuid4(), "ts": now},
            )
            session.execute(
                text("""
                    INSERT INTO quantumguard.provider_invocations (
                        organization_id, request_id, provider, model_id, reserved_at,
                        reserved_input_tokens, reserved_output_tokens, reserved_cost_microusd,
                        settled_at, usage_kind, input_tokens, output_tokens, estimated_cost_microusd
                    ) VALUES (
                        :org, :req, 'bedrock', 'anthropic.claude-sonnet-4', :ts,
                        2000, 1000, 50000, :ts, 'reported', 1500, 400, 12500
                    )
                """),
                {"org": org_id, "req": uuid4(), "ts": now},
            )

        print(
            json.dumps(
                {
                    "orgId": str(org_id),
                    "otherOrgId": str(other_org_id),
                    "runId": str(run_id),
                    "correlationId": str(corr_chain),
                }
            )
        )
    finally:
        owner.engine.dispose()


if __name__ == "__main__":
    main()
