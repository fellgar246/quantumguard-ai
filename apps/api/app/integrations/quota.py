"""Reserve quota before invoking a provider and reconcile its validated usage."""

import logging
from time import perf_counter
from typing import Literal
from uuid import UUID

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.access import AccessError, authorized
from app.database import Database
from app.integrations.provider_contract import (
    InvocationEstimate,
    MeteredUsage,
    Provider,
    ProviderIdentity,
    ProviderOutcome,
    ProviderRecord,
    ProviderRequest,
    ProviderUsage,
    QuotaAmount,
    UnmeteredUsage,
    provider_failure,
    validate_outcome,
)

logger = logging.getLogger("uvicorn.error.quantumguard.provider")
LEDGER_TIMEOUT = text("SET LOCAL statement_timeout = '3s'")
RESERVE = text("""
    SELECT decision, ticket FROM quantumguard.reserve_provider_invocation(
        :request_id, :provider, :model_id, :input_tokens, :output_tokens, :cost
    )
""")
SETTLE = text("""
    SELECT quantumguard.settle_provider_invocation(
        :ticket, :usage_kind, :input_tokens, :output_tokens, :cost
    )
""")


class QuotaLimits(ProviderRecord):
    daily_calls: QuotaAmount
    daily_tokens: QuotaAmount
    monthly_cost_microusd: QuotaAmount


def configure_quota(
    database: Database, organization_id: UUID | None, limits: QuotaLimits
) -> None:
    """Set either the global policy or an organization's policy as an operator."""
    with database.transaction() as session:
        session.execute(LEDGER_TIMEOUT)
        session.execute(text("SELECT pg_advisory_xact_lock(18224, 20)"))
        session.execute(
            text("""
                INSERT INTO quantumguard.provider_quota_policies
                    (organization_id, daily_calls, daily_tokens, monthly_cost_microusd)
                VALUES (:organization_id, :daily_calls, :daily_tokens, :monthly_cost_microusd)
                ON CONFLICT (organization_id) DO UPDATE SET
                    daily_calls = EXCLUDED.daily_calls,
                    daily_tokens = EXCLUDED.daily_tokens,
                    monthly_cost_microusd = EXCLUDED.monthly_cost_microusd
            """),
            {"organization_id": organization_id, **limits.model_dump()},
        )


def _reserve(
    request: Request,
    invocation: ProviderRequest,
    identity: ProviderIdentity,
    estimate: InvocationEstimate,
) -> UUID | Literal["quota_exhausted", "quota_unavailable"]:
    try:
        with authorized(request) as (session, principal):
            if principal.role not in {"admin", "analyst"}:
                raise AccessError(
                    403,
                    "role_denied",
                    "This action requires an administrator or analyst.",
                )
            session.execute(LEDGER_TIMEOUT)
            row = session.execute(
                RESERVE,
                {
                    "request_id": invocation.request_id,
                    "provider": identity.name,
                    "model_id": identity.model_id,
                    "input_tokens": estimate.input_tokens,
                    "output_tokens": invocation.max_output_tokens,
                    "cost": estimate.cost_microusd,
                },
            ).one()
            if row.decision == "reserved" and isinstance(row.ticket, UUID):
                return row.ticket
            if row.decision == "quota_exhausted":
                return "quota_exhausted"
    except SQLAlchemyError:
        return "quota_unavailable"
    return "quota_unavailable"


def _settle(database: Database, ticket: UUID, usage: ProviderUsage) -> bool:
    metered = usage if isinstance(usage, MeteredUsage) else None
    try:
        with database.transaction() as session:
            session.execute(LEDGER_TIMEOUT)
            return (
                session.scalar(
                    SETTLE,
                    {
                        "ticket": ticket,
                        "usage_kind": usage.kind,
                        "input_tokens": metered.input_tokens if metered else None,
                        "output_tokens": metered.output_tokens if metered else None,
                        "cost": metered.estimated_cost_microusd if metered else None,
                    },
                )
                is True
            )
    except SQLAlchemyError:
        return False


def invoke_provider(
    request: Request,
    provider: Provider,
    invocation: ProviderRequest,
    estimate: InvocationEstimate,
) -> ProviderOutcome:
    """Invoke once after a committed reservation, then account on a separate transaction."""
    identity = provider.identity
    ticket = _reserve(request, invocation, identity, estimate)
    if not isinstance(ticket, UUID):
        logger.info(
            "provider.denied request_id=%s provider=%s code=%s",
            invocation.request_id,
            identity.name,
            ticket,
        )
        return provider_failure(
            invocation, identity, ticket, UnmeteredUsage(kind="not_invoked")
        )

    started = perf_counter()
    try:
        reply = provider.invoke(invocation)
        outcome = validate_outcome(
            invocation, identity, reply.model_dump_json().encode("utf-8")
        )
    except TimeoutError:
        outcome = provider_failure(
            invocation, identity, "timeout", UnmeteredUsage(kind="unknown")
        )
    except Exception:  # noqa: BLE001 - adapter exceptions can contain raw transport data.
        outcome = provider_failure(
            invocation, identity, "unavailable", UnmeteredUsage(kind="unknown")
        )

    database: Database = request.app.state.database
    settled = _settle(database, ticket, outcome.usage)
    metered = outcome.usage if isinstance(outcome.usage, MeteredUsage) else None
    logger.info(
        "provider.accounted request_id=%s provider=%s model_id=%s status=%s usage=%s "
        "input_tokens=%s output_tokens=%s estimated_cost_microusd=%s settled=%s duration_ms=%.3f",
        invocation.request_id,
        identity.name,
        identity.model_id,
        outcome.status,
        outcome.usage.kind,
        metered.input_tokens if metered else None,
        metered.output_tokens if metered else None,
        metered.estimated_cost_microusd if metered else None,
        settled,
        (perf_counter() - started) * 1000,
    )
    if not settled:
        return provider_failure(
            invocation, identity, "quota_unavailable", outcome.usage
        )
    return outcome
