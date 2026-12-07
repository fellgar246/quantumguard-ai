from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from io import StringIO
from unittest.mock import patch
from uuid import UUID, uuid4

from alembic import command
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.access import context_value, record_audit
from app.database import Database
from app.evidence_retention import (
    SCAN_RETENTION_ROLE,
    purge_expired_audit,
    purge_expired_evidence,
    set_audit_retention,
    set_evidence_retention,
)
from app.evidence_retention import main as purge_command
from app.provision import configure_scan_retention
from app.provision import main as provision_command
from app.settings import Settings
from integration.test_scan_evidence import ScanEvidenceTestCase, algorithm_observation


class ScanRetentionTests(ScanEvidenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        settings = Settings.from_env()
        self.retention_password = str(uuid4())
        with patch.dict(
            "os.environ", {"QG_SCAN_RETENTION_DB_PASSWORD": self.retention_password}
        ):
            configure_scan_retention(settings)
        self.retention_database = Database(
            settings.model_copy(
                update={
                    "db_user": SCAN_RETENTION_ROLE,
                    "db_password": SecretStr(self.retention_password),
                }
            )
        )
        self.addCleanup(self.retention_database.engine.dispose)

    def assert_retention_days(self, scan: str, days: int) -> None:
        scan_id = UUID(scan.rsplit("/", 1)[1])
        with self.owner.transaction() as session:
            expiry = session.execute(
                text("""
                SELECT run.evidence_expires_at - run.finished_at,
                    report.expires_at = run.evidence_expires_at
                FROM quantumguard.scan_runs AS run
                JOIN quantumguard.scan_reports AS report USING (organization_id, scan_id)
                WHERE run.scan_id = :scan_id
                """),
                {"scan_id": scan_id},
            ).one()
        self.assertEqual(expiry, (timedelta(days=days), True))

    def assert_evidence_status(
        self,
        client: TestClient,
        headers: dict[str, str],
        scan: str,
        expected: int,
    ) -> None:
        details = client.get(scan, headers=headers)
        self.assertEqual(details.status_code, 200, details.text)
        body = details.json()
        for result in (
            client.get(f"{scan}/evidence", headers=headers),
            client.get(f"{scan}/cbom", headers=headers),
            client.get(
                f"/api/v1/applications/{body['scope']['application_id']}/inventory",
                headers=headers,
                params={"scan_id": body["id"]},
            ),
        ):
            self.assertEqual(result.status_code, expected, result.text)
            if expected == 410:
                self.assertEqual(result.json()["code"], "evidence_expired")
                self.assertNotIn("Content-Disposition", result.headers)

    def test_organization_policy_is_fixed_when_evidence_is_published(self) -> None:
        before = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(1)])
        self.assert_retention_days(before, 30)
        with (
            patch(
                "sys.argv",
                [
                    "provision",
                    "evidence-retention",
                    str(self.alpha.organization_id),
                    "7",
                ],
            ),
            redirect_stdout(StringIO()),
        ):
            self.assertEqual(provision_command(), 0)
        alpha = self.publish(
            self.alpha, self.alpha_grant, [algorithm_observation(2)], status="partial"
        )
        beta = self.publish(self.beta, self.beta_grant, [algorithm_observation(3)])
        self.assert_retention_days(before, 30)
        self.assert_retention_days(alpha, 7)
        self.assert_retention_days(beta, 30)
        with self.assertRaises(ValueError):
            set_evidence_retention(self.owner, self.alpha.organization_id, -1)
        with self.assertRaises(ValueError):
            set_evidence_retention(self.owner, uuid4(), 7)
        with (
            self.assertRaises(DBAPIError) as denied,
            self.worker_database.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(
                text(
                    "UPDATE quantumguard.organizations SET evidence_retention_days = 1 WHERE id = :org"
                ),
                {"org": self.alpha.organization_id},
            )
        self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "42501")

    def test_purge_preserves_scan_status_and_only_removes_due_evidence_in_one_organization(
        self,
    ) -> None:
        alpha, alpha_headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        active = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(1)])
        set_evidence_retention(self.owner, self.alpha.organization_id, 0)
        set_evidence_retention(self.owner, self.beta.organization_id, 0)
        expired = self.publish(
            self.alpha, self.alpha_grant, [algorithm_observation(2)], status="partial"
        )
        other = self.publish(self.beta, self.beta_grant, [algorithm_observation(3)])
        self.assert_retention_days(expired, 0)
        before = alpha.get(expired, headers=alpha_headers).json()
        self.assertEqual(
            (before["status"], before["evidence_status"]), ("partial", "expired")
        )
        self.assertEqual(before["evidence_expires_at"], before["finished_at"])
        self.assertEqual(before["attempts"][0]["status"], "partial")
        self.assertIsNone(before["report"])
        self.assert_evidence_status(alpha, alpha_headers, expired, 410)
        self.assert_evidence_status(beta, beta_headers, other, 410)
        self.assertEqual(beta.get(f"{expired}/cbom", headers=beta_headers).status_code, 404)

        expired_id, active_id, other_id = (
            UUID(scan.rsplit("/", 1)[1]) for scan in (expired, active, other)
        )
        with self.retention_database.transaction() as session:
            context_value(session, "organization", self.alpha.organization_id)
            self.assertEqual(
                session.scalars(
                    text("SELECT scan_id FROM quantumguard.scan_reports")
                ).all(),
                [expired_id],
            )
            self.assertEqual(
                session.scalars(
                    text("""
                    DELETE FROM quantumguard.scan_reports WHERE scan_id IN (:active, :other)
                    RETURNING scan_id
                    """),
                    {"active": active_id, "other": other_id},
                ).all(),
                [],
            )
        with (
            self.assertRaises(DBAPIError) as denied,
            self.retention_database.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            session.execute(text("SELECT report FROM quantumguard.scan_reports"))
        self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "42501")

        with (
            patch.dict(
                "os.environ",
                {
                    "QG_DB_USER": SCAN_RETENTION_ROLE,
                    "QG_DB_PASSWORD": self.retention_password,
                },
            ),
            patch("sys.argv", ["scan-retention", str(self.alpha.organization_id)]),
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(purge_command(), 0)
            self.assertIn("Purged 1 scan reports", output.getvalue())

        with self.owner.transaction() as session:
            self.assertCountEqual(
                session.scalars(
                    text("SELECT scan_id FROM quantumguard.scan_reports")
                ).all(),
                [active_id, other_id],
            )
            self.assertCountEqual(
                session.scalars(
                    text("SELECT scan_id FROM quantumguard.scan_evidence")
                ).all(),
                [active_id, other_id],
            )
        self.assertEqual(alpha.get(expired, headers=alpha_headers).json(), before)
        self.assert_evidence_status(alpha, alpha_headers, expired, 410)
        self.assertEqual(beta.get(f"{expired}/cbom", headers=beta_headers).status_code, 404)
        self.assert_evidence_status(alpha, alpha_headers, active, 200)
        self.assertEqual(
            purge_expired_evidence(self.retention_database, self.alpha.organization_id),
            0,
        )
        self.assertEqual(
            purge_expired_evidence(self.retention_database, self.beta.organization_id),
            1,
        )
        self.assert_evidence_status(beta, beta_headers, other, 410)

    def test_purge_batches_skip_locked_rows_and_can_resume(self) -> None:
        set_evidence_retention(self.owner, self.alpha.organization_id, 0)
        first = self.publish(self.alpha, self.alpha_grant, [algorithm_observation(1)])
        for line in (2, 3):
            self.publish(self.alpha, self.alpha_grant, [algorithm_observation(line)])
        first_id = UUID(first.rsplit("/", 1)[1])
        with (
            self.owner.transaction() as session,
            patch("app.evidence_retention.PURGE_BATCH_SIZE", 1),
        ):
            session.execute(
                text(
                    "SELECT scan_id FROM quantumguard.scan_reports WHERE scan_id = :scan FOR UPDATE"
                ),
                {"scan": first_id},
            ).scalar_one()
            self.assertEqual(
                purge_expired_evidence(
                    self.retention_database, self.alpha.organization_id
                ),
                2,
            )
        self.assertEqual(
            purge_expired_evidence(self.retention_database, self.alpha.organization_id),
            1,
        )
        self.assertEqual(
            purge_expired_evidence(self.retention_database, self.alpha.organization_id),
            0,
        )

    def test_audit_backfill_defaults_and_scoped_purge(self) -> None:
        now = datetime.now(UTC)
        old = now - timedelta(days=91)
        alpha = self.alpha.organization_id
        beta = self.beta.organization_id

        def emit(organization: UUID, occurred_at: datetime) -> UUID:
            correlation = uuid4()
            with self.runtime.transaction() as session:
                context_value(session, "organization", organization)
                record_audit(
                    session,
                    organization_id=organization,
                    actor_id=None,
                    correlation_id=correlation,
                    event="retention.fixture",
                    occurred_at=occurred_at,
                )
            return correlation

        command.downgrade(self.config, "0010_evidence_retention")
        alpha_old, beta_old = emit(alpha, old), emit(beta, old)
        alpha_fresh = emit(alpha, now)
        command.upgrade(self.config, "head")
        set_audit_retention(self.owner, alpha, 14)
        alpha_override = emit(alpha, now)
        with self.owner.transaction() as session:
            self.assertEqual(
                session.execute(
                    text("""SELECT evidence_retention_days, audit_retention_days, artifact_retention_days
                    FROM quantumguard.organizations WHERE id = :beta"""),
                    {"beta": beta},
                ).one(),
                (30, 90, 30),
            )
            rows: dict[UUID, timedelta] = {
                correlation: duration
                for correlation, duration in session.execute(
                    text("""
                SELECT correlation_id, expires_at - occurred_at FROM quantumguard.audit_events
                """)
                )
            }
        self.assertEqual(
            rows,
            {
                alpha_old: timedelta(days=90),
                beta_old: timedelta(days=90),
                alpha_fresh: timedelta(days=90),
                alpha_override: timedelta(days=14),
            },
        )
        with (
            self.assertRaises(DBAPIError) as denied,
            self.runtime.transaction() as session,
        ):
            context_value(session, "organization", alpha)
            session.execute(text("DELETE FROM quantumguard.audit_events"))
        self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "42501")
        self.assertEqual(purge_expired_audit(self.retention_database, alpha), 1)
        self.assertEqual(purge_expired_audit(self.retention_database, alpha), 0)
        with self.owner.transaction() as session:
            retained = session.scalars(
                text("SELECT correlation_id FROM quantumguard.audit_events")
            ).all()
        self.assertCountEqual(retained, [beta_old, alpha_fresh, alpha_override])
