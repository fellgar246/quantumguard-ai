"""Exercise B25 evaluation run persistence and read-only scoped API in PostgreSQL."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.evaluations.contracts import parse_evaluation_corpus
from app.evaluations.runner import run_evaluation_corpus
from app.evaluations.store import record_evaluation_run
from app.provision import create_user
from integration.test_scan_evidence import ScanEvidenceTestCase
from integration.test_scan_jobs import ADMIN_EMAIL

VIEWER_EMAIL = "eval-viewer@fixture.example"
EVAL_RUNS_PATH = "/api/v1/evaluation-runs"
CORPUS_PATH = Path("/evaluations/datasets/baseline.v1.json")


class EvaluationRunsStoreTests(ScanEvidenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        org = self.alpha.organization_id
        with self.owner.transaction() as session:
            viewer_id = create_user(session, VIEWER_EMAIL, self.password)
            session.execute(
                text("""
                    INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                    VALUES (:org, :user, 'viewer')
                """),
                {"org": org, "user": viewer_id},
            )
        self.admin_client = self.signed_in(ADMIN_EMAIL, organization_id=org)
        self.viewer_client = self.signed_in(VIEWER_EMAIL, organization_id=org)
        self.beta_admin = self.signed_in(
            ADMIN_EMAIL, organization_id=self.beta.organization_id
        )
        self.corpus = parse_evaluation_corpus(CORPUS_PATH.read_bytes())

    def test_scoped_list_detail_filters_cursor_pagination_and_append_only(self) -> None:
        all_report = run_evaluation_corpus(self.corpus, split="all")
        holdout_report = run_evaluation_corpus(self.corpus, split="holdout")
        t1 = datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)
        t2 = t1 + timedelta(minutes=5)

        with self.owner.transaction() as session:
            run_1 = record_evaluation_run(
                session,
                organization_id=self.alpha.organization_id,
                actor_id=self.alpha.user_id,
                report=all_report,
                recorded_at=t1,
            )
            run_2 = record_evaluation_run(
                session,
                organization_id=self.alpha.organization_id,
                actor_id=self.alpha.user_id,
                report=holdout_report,
                recorded_at=t2,
            )

        # Viewer can list, filter, paginate and inspect detail (read-only, no run-on-view)
        viewer, v_headers = self.viewer_client
        p1 = viewer.get(f"{EVAL_RUNS_PATH}?limit=1", headers=v_headers)
        self.assertEqual(p1.status_code, 200, p1.text)
        body1 = p1.json()
        self.assertEqual(len(body1["items"]), 1)
        self.assertEqual(body1["items"][0]["id"], str(run_2))
        self.assertEqual(body1["items"][0]["split_filter"], "holdout")
        self.assertEqual(body1["items"][0]["scanner_precision"]["display"], "N/A")
        self.assertIsNotNone(body1["next_cursor"])

        p2 = viewer.get(
            f"{EVAL_RUNS_PATH}?limit=1&cursor={body1['next_cursor']}",
            headers=v_headers,
        )
        self.assertEqual(p2.status_code, 200, p2.text)
        body2 = p2.json()
        self.assertEqual(len(body2["items"]), 1)
        self.assertEqual(body2["items"][0]["id"], str(run_1))
        self.assertEqual(body2["items"][0]["scanner_precision"]["display"], "100.0%")
        self.assertIsNone(body2["next_cursor"])

        # Filter by split_filter=holdout returns only run_2
        filtered = viewer.get(
            f"{EVAL_RUNS_PATH}?split_filter=holdout&provider_mode=simulated_offline",
            headers=v_headers,
        )
        self.assertEqual(filtered.status_code, 200, filtered.text)
        self.assertEqual([item["id"] for item in filtered.json()["items"]], [str(run_2)])

        # Detail endpoint returns full report with per-language metrics and targets
        detail = viewer.get(f"{EVAL_RUNS_PATH}/{run_1}", headers=v_headers)
        self.assertEqual(detail.status_code, 200, detail.text)
        detail_json = detail.json()
        self.assertEqual(detail_json["id"], str(run_1))
        self.assertEqual(detail_json["status"], "passed")
        self.assertEqual(detail_json["report"]["total_cases"], 17)
        self.assertEqual(
            detail_json["report"]["scanner_metrics"]["by_language"]["typescript"]["precision"]["display"],
            "N/A",
        )

        # Foreign organization sees empty list and 404 on detail
        beta, b_headers = self.beta_admin
        beta_list = beta.get(EVAL_RUNS_PATH, headers=b_headers)
        self.assertEqual(beta_list.status_code, 200)
        self.assertEqual(beta_list.json()["items"], [])
        self.assertEqual(
            beta.get(f"{EVAL_RUNS_PATH}/{run_1}", headers=b_headers).status_code,
            404,
        )
        self.assertEqual(
            viewer.get(f"{EVAL_RUNS_PATH}/{uuid4()}", headers=v_headers).status_code,
            404,
        )

        # Append-only trigger blocks DELETE/UPDATE
        with self.assertRaises(DBAPIError), self.owner.transaction() as session:
            session.execute(
                text("DELETE FROM quantumguard.evaluation_runs WHERE id = :id"),
                {"id": run_1},
            )
