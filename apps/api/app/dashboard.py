"""Read the authorized overview from recorded B15 measurements."""

from itertools import islice
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request
from pydantic import ConfigDict, Field

from app.access import not_found
from app.contracts import (
    API_PREFIX,
    Cursor,
    CursorQuery,
    decode_uuid_cursor,
    encode_uuid_cursor,
    invalid_cursor,
)
from app.risk.catalog import PolicyModel
from app.risk.readiness_history import ReadinessHistoryPage, read_readiness_history
from app.risk.readiness_portfolio import (
    ReadinessPortfolio,
    RecordedApplicationReadiness,
    read_recorded_application_readiness,
    summarize_readiness_portfolio,
)
from app.scans import SESSION_SECURITY, WORKSPACE_HEADER, scan_access

router = APIRouter(prefix=API_PREFIX, tags=["Dashboard"])


class DashboardQuery(CursorQuery):
    model_config = ConfigDict(extra="forbid")
    application_id: UUID | None = None


class DashboardApplicationPage(PolicyModel):
    items: tuple[RecordedApplicationReadiness, ...]
    next_cursor: Cursor | None


class DashboardWorkspace(PolicyModel):
    scope: Literal["workspace"]
    portfolio: ReadinessPortfolio
    applications: DashboardApplicationPage


class DashboardApplication(PolicyModel):
    scope: Literal["application"]
    portfolio: ReadinessPortfolio
    application: RecordedApplicationReadiness
    history: ReadinessHistoryPage


Dashboard = Annotated[
    DashboardWorkspace | DashboardApplication, Field(discriminator="scope")
]


@router.get(
    "/dashboard",
    operation_id="readSecurityDashboard",
    summary="Read the active workspace's recorded readiness overview",
    description=(
        "Requires an administrator or analyst in the active workspace. Without application_id, "
        "limit and cursor page the application summaries. With application_id they page the "
        "selected application's B15 history. The portfolio always covers the active workspace. "
        "Measurements include covered and eligible units, score in basis points, and critical "
        "counts. Application and assessment IDs link to the scoped readiness and findings APIs. "
        "The application history preserves B15 comparison statuses, reasons and nullable deltas."
    ),
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def read_security_dashboard(
    query: Annotated[DashboardQuery, Query()], request: Request
) -> Dashboard:
    with scan_access(request) as (session, principal):
        applications = tuple(
            read_recorded_application_readiness(session, principal.organization_id)
        )

        if query.application_id is not None:
            selected = next(
                (
                    item
                    for item in applications
                    if item.application_id == query.application_id
                ),
                None,
            )
            if selected is None:
                raise not_found()
            if selected.latest_assessment_id is None:
                if query.cursor is not None:
                    raise invalid_cursor()
                history = ReadinessHistoryPage(items=(), next_cursor=None)
            else:
                history = read_readiness_history(
                    session,
                    principal,
                    selected.application_id,
                    query,
                    through_assessment_id=selected.latest_assessment_id,
                )
            return DashboardApplication(
                scope="application",
                portfolio=summarize_readiness_portfolio(applications),
                application=selected,
                history=history,
            )

        key = "dashboard-applications"
        position = None
        if query.cursor is not None:
            position = decode_uuid_cursor(query.cursor, principal, key)
            if position is None:
                raise invalid_cursor()
        page = tuple(
            islice(
                (
                    item
                    for item in applications
                    if position is None or item.application_id > position
                ),
                query.limit + 1,
            )
        )
        return DashboardWorkspace(
            scope="workspace",
            portfolio=summarize_readiness_portfolio(applications),
            applications=DashboardApplicationPage(
                items=page[: query.limit],
                next_cursor=encode_uuid_cursor(
                    page[query.limit - 1].application_id, principal, key
                )
                if len(page) > query.limit
                else None,
            ),
        )
