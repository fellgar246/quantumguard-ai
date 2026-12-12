"""PostgreSQL persistence and scoped read-only queries for B25 evaluation runs."""

import json
from datetime import UTC, datetime
from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import Request
from pydantic import Field
from sqlalchemy import RowMapping, text
from sqlalchemy.orm import Session

from app.access import authorized, not_found
from app.contracts import Cursor, decode_uuid_cursor, encode_uuid_cursor, invalid_cursor
from app.evaluations.contracts import EvalRecord
from app.evaluations.metrics import (
    EvaluationReport,
    GateOutcome,
    RateMetric,
)
from app.knowledge.ingest import canonical_json
from app.scanner_contract import Digest
from app.scans import UtcTime

SplitFilter = Literal["all", "dev", "holdout"]
ProviderModeFilter = Literal["simulated_offline", "live_bedrock"]
RunStatus = Literal["passed", "failed"]


class EvaluationRunSummary(EvalRecord):
    id: UUID
    corpus_id: str
    corpus_version: str
    split_filter: SplitFilter
    provider_mode: ProviderModeFilter
    status: RunStatus
    total_cases: int
    passed_cases: int
    failed_cases: int
    critical_failures: int
    report_sha256: Digest
    recorded_at: UtcTime
    scanner_precision: RateMetric
    scanner_recall: RateMetric
    citation_grounding: RateMetric
    critical_negative_block_rate: RateMetric
    gates: tuple[GateOutcome, ...]


class EvaluationRunPage(EvalRecord):
    items: tuple[EvaluationRunSummary, ...]
    next_cursor: str | None


class EvaluationRunDetail(EvalRecord):
    id: UUID
    status: RunStatus
    report_sha256: Digest
    recorded_by: UUID
    recorded_at: UtcTime
    report: EvaluationReport


def record_evaluation_run(
    session: Session,
    *,
    organization_id: UUID,
    actor_id: UUID,
    report: EvaluationReport,
    run_id: UUID | None = None,
    recorded_at: datetime | None = None,
) -> UUID:
    """Persist one immutable evaluation report in PostgreSQL."""
    assigned_id = uuid4() if run_id is None else run_id
    timestamp = datetime.now(UTC) if recorded_at is None else recorded_at.astimezone(UTC)
    payload = report.model_dump(mode="json")
    canonical = canonical_json(payload).encode("utf-8")
    report_sha256 = "sha256:" + sha256(canonical).hexdigest()
    status: RunStatus = "passed" if report.passed else "failed"

    session.execute(
        text("""
            INSERT INTO quantumguard.evaluation_runs (
                organization_id, id, corpus_id, corpus_version, split_filter,
                provider_mode, status, total_cases, passed_cases, failed_cases,
                critical_failures, report_sha256, report, recorded_by, recorded_at
            ) VALUES (
                :org, :id, :corpus_id, :corpus_version, :split_filter,
                :provider_mode, :status, :total_cases, :passed_cases, :failed_cases,
                :critical_failures, :report_sha256, CAST(:report AS jsonb),
                :recorded_by, :recorded_at
            )
        """),
        {
            "org": organization_id,
            "id": assigned_id,
            "corpus_id": report.corpus_id,
            "corpus_version": report.corpus_version,
            "split_filter": report.split_filter,
            "provider_mode": report.provider_mode,
            "status": status,
            "total_cases": report.total_cases,
            "passed_cases": report.passed_cases,
            "failed_cases": report.failed_cases,
            "critical_failures": report.critical_failures,
            "report_sha256": report_sha256,
            "report": json.dumps(payload),
            "recorded_by": actor_id,
            "recorded_at": timestamp,
        },
    )
    return assigned_id


def _summary_from_row(row: RowMapping) -> EvaluationRunSummary:
    report = EvaluationReport.model_validate_json(json.dumps(row["report"]))
    return EvaluationRunSummary(
        id=row["id"],
        corpus_id=row["corpus_id"],
        corpus_version=row["corpus_version"],
        split_filter=row["split_filter"],
        provider_mode=row["provider_mode"],
        status=row["status"],
        total_cases=row["total_cases"],
        passed_cases=row["passed_cases"],
        failed_cases=row["failed_cases"],
        critical_failures=row["critical_failures"],
        report_sha256=row["report_sha256"],
        recorded_at=row["recorded_at"],
        scanner_precision=report.scanner_metrics.overall.precision,
        scanner_recall=report.scanner_metrics.overall.recall,
        citation_grounding=report.governance_metrics.citation_grounding,
        critical_negative_block_rate=report.governance_metrics.critical_negative_block_rate,
        gates=report.gates,
    )


def list_evaluation_runs(
    request: Request,
    *,
    corpus_id: str | None = None,
    corpus_version: str | None = None,
    split_filter: SplitFilter | None = None,
    provider_mode: ProviderModeFilter | None = None,
    limit: Annotated[int, Field(ge=1, le=100)] = 25,
    cursor: Cursor | None = None,
) -> EvaluationRunPage:
    with authorized(request) as (session, principal):
        cursor_key = (
            f"evaluation-runs:{corpus_id or ''}:{corpus_version or ''}:"
            f"{split_filter or ''}:{provider_mode or ''}"
        )
        cursor_recorded: datetime | None = None
        cursor_id: UUID | None = None
        if cursor is not None:
            cursor_id = decode_uuid_cursor(cursor, principal, cursor_key)
            if cursor_id is None:
                raise invalid_cursor()
            position = session.execute(
                text("""
                    SELECT recorded_at FROM quantumguard.evaluation_runs
                    WHERE organization_id = :org AND id = :id
                """),
                {"org": principal.organization_id, "id": cursor_id},
            ).scalar_one_or_none()
            if position is None:
                raise invalid_cursor()
            cursor_recorded = position

        rows = session.execute(
            text("""
                SELECT id, corpus_id, corpus_version, split_filter, provider_mode,
                       status, total_cases, passed_cases, failed_cases,
                       critical_failures, report_sha256, report, recorded_at
                FROM quantumguard.evaluation_runs
                WHERE organization_id = :org
                  AND (CAST(:corpus_id AS text) IS NULL OR corpus_id = CAST(:corpus_id AS text))
                  AND (CAST(:corpus_version AS text) IS NULL OR corpus_version = CAST(:corpus_version AS text))
                  AND (CAST(:split_filter AS text) IS NULL OR split_filter = CAST(:split_filter AS text))
                  AND (CAST(:provider_mode AS text) IS NULL OR provider_mode = CAST(:provider_mode AS text))
                  AND (
                      CAST(:cursor_recorded AS timestamptz) IS NULL
                      OR (recorded_at, id) < (CAST(:cursor_recorded AS timestamptz), CAST(:cursor_id AS uuid))
                  )
                ORDER BY recorded_at DESC, id DESC
                LIMIT :limit
            """),
            {
                "org": principal.organization_id,
                "corpus_id": corpus_id,
                "corpus_version": corpus_version,
                "split_filter": split_filter,
                "provider_mode": provider_mode,
                "cursor_recorded": cursor_recorded,
                "cursor_id": cursor_id,
                "limit": limit + 1,
            },
        ).mappings().all()

        has_more = len(rows) > limit
        page_rows = rows[:limit]
        items = tuple(_summary_from_row(row) for row in page_rows)
        next_cursor = (
            encode_uuid_cursor(page_rows[-1]["id"], principal, cursor_key)
            if has_more and page_rows
            else None
        )
        return EvaluationRunPage(items=items, next_cursor=next_cursor)


def read_evaluation_run(
    request: Request, *, run_id: UUID
) -> EvaluationRunDetail:
    with authorized(request) as (session, principal):
        row = session.execute(
            text("""
                SELECT id, status, report_sha256, recorded_by, recorded_at, report
                FROM quantumguard.evaluation_runs
                WHERE organization_id = :org AND id = :id
            """),
            {"org": principal.organization_id, "id": run_id},
        ).mappings().first()
        if row is None:
            raise not_found()
        report = EvaluationReport.model_validate_json(json.dumps(row["report"]))
        return EvaluationRunDetail(
            id=row["id"],
            status=row["status"],
            report_sha256=row["report_sha256"],
            recorded_by=row["recorded_by"],
            recorded_at=row["recorded_at"],
            report=report,
        )
