"""Tenant-scoped read-only audit timeline and provider usage/cost summary routes."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy import text
from sqlalchemy.exc import OperationalError, TimeoutError

from app.access import AccessError, authorized
from app.contracts import (
    API_PREFIX,
    Cursor,
    decode_uuid_cursor,
    encode_uuid_cursor,
    invalid_cursor,
)
from app.scans import SESSION_SECURITY, WORKSPACE_HEADER, UtcTime

router = APIRouter(prefix=API_PREFIX, tags=["Observability"])
READ_PARAMETERS = [WORKSPACE_HEADER]

AuditOutcome = Literal["success", "denied"]
UsageBucketKind = Literal["simulated", "reported", "unknown", "not_invoked", "pending"]


class ObservabilityRecord(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class AuditEventItem(ObservabilityRecord):
    id: UUID
    actor_id: UUID | None
    correlation_id: UUID
    event_type: str
    outcome: AuditOutcome
    resource_id: UUID | None
    occurred_at: UtcTime
    expires_at: UtcTime
    event_hash: str


class AuditEventPage(ObservabilityRecord):
    items: tuple[AuditEventItem, ...]
    next_cursor: str | None
    audit_retention_days: int


class UsageBucket(ObservabilityRecord):
    provider: Literal["mock", "bedrock"]
    usage_kind: UsageBucketKind
    invocations: int
    input_tokens: int | None
    output_tokens: int | None
    reserved_cost_microusd: int
    estimated_cost_microusd: int | None


class QuotaPolicyView(ObservabilityRecord):
    status: Literal["configured", "unavailable"]
    daily_calls: int | None = None
    daily_tokens: int | None = None
    monthly_cost_microusd: int | None = None


class RetentionPolicyView(ObservabilityRecord):
    evidence_retention_days: int
    audit_retention_days: int
    artifact_retention_days: int


class UsageSummaryView(ObservabilityRecord):
    window_start: UtcTime
    window_end: UtcTime
    policy: QuotaPolicyView
    retention: RetentionPolicyView
    buckets: tuple[UsageBucket, ...]


@contextmanager
def _service() -> Iterator[None]:
    try:
        yield
    except (OperationalError, TimeoutError):
        raise AccessError(
            503,
            "observability_unavailable",
            "The observability service is temporarily unavailable.",
        ) from None


@router.get(
    "/audit-events",
    operation_id="listAuditEvents",
    summary="List tenant-scoped append-only audit events with correlation and filters",
    openapi_extra={"security": SESSION_SECURITY, "parameters": READ_PARAMETERS},
)
def get_audit_events(
    request: Request,
    event_type: str | None = None,
    outcome: AuditOutcome | None = None,
    correlation_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: Annotated[Cursor | None, Query()] = None,
) -> AuditEventPage:
    with _service(), authorized(request) as (session, principal):
        cursor_key = f"audit-events:{event_type or ''}:{outcome or ''}:{correlation_id or ''}"
        cursor_occurred: datetime | None = None
        cursor_id: UUID | None = None
        if cursor is not None:
            cursor_id = decode_uuid_cursor(cursor, principal, cursor_key)
            if cursor_id is None:
                raise invalid_cursor()
            position = session.execute(
                text("""
                    SELECT occurred_at FROM quantumguard.audit_events
                    WHERE organization_id = :org AND id = :id
                """),
                {"org": principal.organization_id, "id": cursor_id},
            ).scalar_one_or_none()
            if position is None:
                raise invalid_cursor()
            cursor_occurred = position

        retention_days = session.execute(
            text("""
                SELECT audit_retention_days FROM quantumguard.organizations
                WHERE id = :org
            """),
            {"org": principal.organization_id},
        ).scalar_one()

        rows = session.execute(
            text("""
                SELECT id, actor_id, correlation_id, event_type, outcome,
                       resource_id, occurred_at, expires_at, event_hash
                FROM quantumguard.audit_events
                WHERE organization_id = :org
                  AND (CAST(:event_type AS text) IS NULL OR event_type = CAST(:event_type AS text))
                  AND (CAST(:outcome AS text) IS NULL OR outcome = CAST(:outcome AS text))
                  AND (CAST(:correlation_id AS uuid) IS NULL OR correlation_id = CAST(:correlation_id AS uuid))
                  AND (
                      CAST(:cursor_occurred AS timestamptz) IS NULL
                      OR (occurred_at, id) < (CAST(:cursor_occurred AS timestamptz), CAST(:cursor_id AS uuid))
                  )
                ORDER BY occurred_at DESC, id DESC
                LIMIT :limit
            """),
            {
                "org": principal.organization_id,
                "event_type": event_type,
                "outcome": outcome,
                "correlation_id": correlation_id,
                "cursor_occurred": cursor_occurred,
                "cursor_id": cursor_id,
                "limit": limit + 1,
            },
        ).mappings().all()

        has_more = len(rows) > limit
        page_rows = rows[:limit]
        items = tuple(
            AuditEventItem(
                id=row["id"],
                actor_id=row["actor_id"],
                correlation_id=row["correlation_id"],
                event_type=row["event_type"],
                outcome=row["outcome"],
                resource_id=row["resource_id"],
                occurred_at=row["occurred_at"],
                expires_at=row["expires_at"],
                event_hash=row["event_hash"],
            )
            for row in page_rows
        )
        next_cursor = (
            encode_uuid_cursor(page_rows[-1]["id"], principal, cursor_key)
            if has_more and page_rows
            else None
        )
        return AuditEventPage(
            items=items,
            next_cursor=next_cursor,
            audit_retention_days=int(retention_days),
        )


@router.get(
    "/usage-summary",
    operation_id="readUsageSummary",
    summary="Read tenant-scoped provider usage, estimated vs simulated cost and retention policy",
    openapi_extra={"security": SESSION_SECURITY, "parameters": READ_PARAMETERS},
)
def get_usage_summary(request: Request) -> UsageSummaryView:
    with _service(), authorized(request) as (session, principal):
        now = datetime.now(UTC)
        month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

        org_row = session.execute(
            text("""
                SELECT evidence_retention_days, audit_retention_days, artifact_retention_days
                FROM quantumguard.organizations
                WHERE id = :org
            """),
            {"org": principal.organization_id},
        ).mappings().one()

        policy_row = session.execute(
            text("""
                SELECT daily_calls, daily_tokens, monthly_cost_microusd
                FROM quantumguard.provider_quota_policies
                WHERE organization_id = :org
            """),
            {"org": principal.organization_id},
        ).mappings().first()

        policy = (
            QuotaPolicyView(
                status="configured",
                daily_calls=int(policy_row["daily_calls"]),
                daily_tokens=int(policy_row["daily_tokens"]),
                monthly_cost_microusd=int(policy_row["monthly_cost_microusd"]),
            )
            if policy_row is not None
            else QuotaPolicyView(status="unavailable")
        )

        usage_rows = session.execute(
            text("""
                SELECT provider,
                       COALESCE(usage_kind, 'pending') AS usage_kind,
                       COUNT(*) AS invocations,
                       SUM(input_tokens) AS input_tokens,
                       SUM(output_tokens) AS output_tokens,
                       COALESCE(SUM(reserved_cost_microusd), 0) AS reserved_cost_microusd,
                       SUM(estimated_cost_microusd) AS estimated_cost_microusd
                FROM quantumguard.provider_invocations
                WHERE organization_id = :org
                  AND reserved_at >= :month_start
                GROUP BY provider, COALESCE(usage_kind, 'pending')
                ORDER BY provider ASC, usage_kind ASC
            """),
            {"org": principal.organization_id, "month_start": month_start},
        ).mappings().all()

        buckets = tuple(
            UsageBucket(
                provider=row["provider"],
                usage_kind=row["usage_kind"],
                invocations=int(row["invocations"]),
                input_tokens=int(row["input_tokens"]) if row["input_tokens"] is not None else None,
                output_tokens=int(row["output_tokens"]) if row["output_tokens"] is not None else None,
                reserved_cost_microusd=int(row["reserved_cost_microusd"]),
                estimated_cost_microusd=(
                    int(row["estimated_cost_microusd"])
                    if row["estimated_cost_microusd"] is not None
                    else None
                ),
            )
            for row in usage_rows
        )
        return UsageSummaryView(
            window_start=month_start,
            window_end=now,
            policy=policy,
            retention=RetentionPolicyView(
                evidence_retention_days=int(org_row["evidence_retention_days"]),
                audit_retention_days=int(org_row["audit_retention_days"]),
                artifact_retention_days=int(org_row["artifact_retention_days"]),
            ),
            buckets=buckets,
        )
