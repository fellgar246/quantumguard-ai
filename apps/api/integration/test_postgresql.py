from unittest import TestCase

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.database import Database
from app.settings import Settings

BASE_REVISION = "0001_application_schema"
ARTIFACT_POLICY_REVISION = "0011_audit_retention"
CBOM_REVISION = "0012_cbom_versions"
TLS_JOBS_REVISION = "0013_tls_jobs"
TLS_EXECUTOR_REVISION = "0014_tls_executor"
RISK_REVISION = "0015_risk_assessments"
READINESS_REVISION = "0016_readiness_history"
KNOWLEDGE_REVISION = "0017_knowledge_versions"
PROVENANCE_REVISION = "0018_knowledge_provenance"
RETRIEVAL_REVISION = "0019_knowledge_retrieval"
QUOTA_REVISION = "0020_provider_quota"
CHECKPOINT_REVISION = "0021_agent_checkpoints"
COMPATIBILITY_REVISION = "0022_library_compatibility"
PLAN_REVISION = "0023_migration_plans"
APPROVAL_REVISION = "0024_plan_approvals"
REMEDIATION_REVISION = "0025_lab_remediations"
EVIDENCE_REVISION = "0026_signed_evidence"
EVALUATION_REVISION = "0027_evaluation_runs"
HEAD_REVISION = "0028_audit_and_usage_reads"


class PostgreSQLTests(TestCase):
    def setUp(self) -> None:
        settings = Settings.from_env()
        self.assertEqual(
            (settings.db_host, settings.db_name), ("db-test", "quantumguard_test")
        )
        self.database = Database(settings)
        self.addCleanup(self.database.engine.dispose)
        self.config = Config("alembic.ini")
        self.addCleanup(command.downgrade, self.config, "base")
        self.assertIsNone(self.current_revision())

    def current_revision(self) -> str | None:
        with self.database.engine.connect() as connection:
            return MigrationContext.configure(connection).get_current_revision()

    def scalar(self, statement: str) -> object:
        with self.database.engine.connect() as connection:
            return connection.scalar(text(statement))

    def test_empty_database_migrates_to_head(self) -> None:
        command.upgrade(self.config, "head")
        self.assertEqual(self.current_revision(), HEAD_REVISION)
        self.assertEqual(self.scalar("SELECT '[1,2]'::vector::text"), "[1,2]")
        self.assertEqual(self.scalar("SHOW TimeZone"), "UTC")
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.cbom_versions') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.tls_attempts') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.risk_findings') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.risk_assessment_application_history') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.knowledge_chunks') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.active_knowledge_source_metadata') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.knowledge_retrieval_active') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.provider_invocations') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.agent_runs') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.agent_checkpoints') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.library_compatibility_active') IS NOT NULL"))
        for table in (
            "migration_plan_revisions",
            "migration_plan_validations",
            "approval_requests",
            "approval_events",
            "remediations",
            "remediation_events",
            "signed_artifacts",
            "signed_artifact_payloads",
            "artifact_signatures",
            "evaluation_runs",
        ):
            self.assertIsNotNone(self.scalar(f"SELECT to_regclass('quantumguard.{table}')"))

    def test_previous_revision_upgrades_and_downgrades(self) -> None:
        command.upgrade(self.config, BASE_REVISION)
        self.assertEqual(self.current_revision(), BASE_REVISION)
        self.assertTrue(
            self.scalar("SELECT to_regnamespace('quantumguard') IS NOT NULL")
        )
        self.assertFalse(
            self.scalar(
                "SELECT EXISTS (SELECT FROM pg_extension WHERE extname = 'vector')"
            )
        )
        command.upgrade(self.config, ARTIFACT_POLICY_REVISION)
        with self.database.transaction() as session:
            session.execute(text("""
                INSERT INTO quantumguard.organizations (id, name, artifact_retention_days)
                VALUES (gen_random_uuid(), 'Upgrade fixture', 17)
                """))
        command.upgrade(self.config, "head")
        self.assertEqual(self.current_revision(), HEAD_REVISION)
        self.assertEqual(self.scalar("SELECT artifact_retention_days FROM quantumguard.organizations"), 17)
        self.assertTrue(self.scalar("""
            SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'quantumguard'
                AND table_name = 'risk_assessments' AND column_name = 'readiness_measurement')
        """))
        command.downgrade(self.config, EVALUATION_REVISION)
        self.assertEqual(self.current_revision(), EVALUATION_REVISION)
        command.downgrade(self.config, EVIDENCE_REVISION)
        self.assertEqual(self.current_revision(), EVIDENCE_REVISION)
        self.assertIsNone(self.scalar("SELECT to_regclass('quantumguard.evaluation_runs')"))
        self.assertIsNotNone(self.scalar("SELECT to_regclass('quantumguard.signed_artifacts')"))
        command.downgrade(self.config, REMEDIATION_REVISION)
        self.assertEqual(self.current_revision(), REMEDIATION_REVISION)
        for table in ("signed_artifacts", "signed_artifact_payloads", "artifact_signatures"):
            self.assertIsNone(self.scalar(f"SELECT to_regclass('quantumguard.{table}')"))
        self.assertIsNotNone(self.scalar("SELECT to_regclass('quantumguard.remediation_events')"))
        command.downgrade(self.config, APPROVAL_REVISION)
        self.assertEqual(self.current_revision(), APPROVAL_REVISION)
        for table in ("remediations", "remediation_events"):
            self.assertIsNone(self.scalar(f"SELECT to_regclass('quantumguard.{table}')"))
        self.assertIsNone(
            self.scalar(
                "SELECT to_regprocedure("
                "'quantumguard.approval_effect_allowed(uuid, uuid, uuid, timestamptz)')"
            )
        )
        self.assertIsNotNone(self.scalar("SELECT to_regclass('quantumguard.approval_events')"))
        command.downgrade(self.config, PLAN_REVISION)
        self.assertEqual(self.current_revision(), PLAN_REVISION)
        for table in ("approval_requests", "approval_events"):
            self.assertIsNone(self.scalar(f"SELECT to_regclass('quantumguard.{table}')"))
        self.assertIsNotNone(
            self.scalar("SELECT to_regclass('quantumguard.migration_plan_validations')")
        )
        command.downgrade(self.config, COMPATIBILITY_REVISION)
        self.assertEqual(self.current_revision(), COMPATIBILITY_REVISION)
        for table in ("migration_plan_revisions", "migration_plan_validations"):
            self.assertIsNone(self.scalar(f"SELECT to_regclass('quantumguard.{table}')"))
        self.assertIsNotNone(
            self.scalar("SELECT to_regclass('quantumguard.library_compatibility_active')")
        )
        command.downgrade(self.config, CHECKPOINT_REVISION)
        self.assertEqual(self.current_revision(), CHECKPOINT_REVISION)
        self.assertIsNone(self.scalar("SELECT to_regclass('quantumguard.library_compatibility_matrices')"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.agent_checkpoints') IS NOT NULL"))
        command.downgrade(self.config, QUOTA_REVISION)
        self.assertEqual(self.current_revision(), QUOTA_REVISION)
        self.assertIsNone(self.scalar("SELECT to_regclass('quantumguard.agent_checkpoints')"))
        self.assertIsNone(self.scalar("SELECT to_regclass('quantumguard.agent_runs')"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.provider_invocations') IS NOT NULL"))
        command.downgrade(self.config, RETRIEVAL_REVISION)
        self.assertEqual(self.current_revision(), RETRIEVAL_REVISION)
        self.assertFalse(self.scalar("SELECT to_regclass('quantumguard.provider_invocations') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.knowledge_retrieval_active') IS NOT NULL"))
        command.downgrade(self.config, PROVENANCE_REVISION)
        self.assertEqual(self.current_revision(), PROVENANCE_REVISION)
        self.assertFalse(self.scalar("SELECT to_regclass('quantumguard.knowledge_retrieval_active') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.active_knowledge_source_metadata') IS NOT NULL"))
        command.downgrade(self.config, KNOWLEDGE_REVISION)
        self.assertEqual(self.current_revision(), KNOWLEDGE_REVISION)
        self.assertFalse(self.scalar("SELECT to_regclass('quantumguard.active_knowledge_source_metadata') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.knowledge_source_versions') IS NOT NULL"))
        command.downgrade(self.config, READINESS_REVISION)
        self.assertEqual(self.current_revision(), READINESS_REVISION)
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.risk_assessment_application_history') IS NOT NULL"))
        self.assertFalse(self.scalar("SELECT to_regclass('quantumguard.knowledge_source_versions') IS NOT NULL"))
        command.downgrade(self.config, RISK_REVISION)
        self.assertEqual(self.current_revision(), RISK_REVISION)
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.risk_assessments') IS NOT NULL"))
        self.assertFalse(self.scalar("SELECT to_regclass('quantumguard.risk_assessment_application_history') IS NOT NULL"))
        command.downgrade(self.config, TLS_EXECUTOR_REVISION)
        self.assertFalse(self.scalar("SELECT to_regclass('quantumguard.risk_assessments') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.tls_attempts') IS NOT NULL"))
        command.downgrade(self.config, TLS_JOBS_REVISION)
        self.assertEqual(self.current_revision(), TLS_JOBS_REVISION)
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.tls_attempts') IS NOT NULL"))
        command.downgrade(self.config, CBOM_REVISION)
        self.assertFalse(self.scalar("SELECT to_regclass('quantumguard.tls_jobs') IS NOT NULL"))
        self.assertTrue(self.scalar("SELECT to_regclass('quantumguard.cbom_versions') IS NOT NULL"))
        command.upgrade(self.config, "head")
        self.assertEqual(self.current_revision(), HEAD_REVISION)
        command.downgrade(self.config, ARTIFACT_POLICY_REVISION)
        self.assertEqual(self.current_revision(), ARTIFACT_POLICY_REVISION)
        self.assertFalse(self.scalar("SELECT to_regclass('quantumguard.cbom_versions') IS NOT NULL"))
        self.assertEqual(self.scalar("SELECT artifact_retention_days FROM quantumguard.organizations"), 17)
        command.downgrade(self.config, BASE_REVISION)
        self.assertEqual(self.current_revision(), BASE_REVISION)
        self.assertFalse(
            self.scalar(
                "SELECT EXISTS (SELECT FROM pg_extension WHERE extname = 'vector')"
            )
        )
        command.downgrade(self.config, "base")
        self.assertIsNone(self.current_revision())
        self.assertFalse(
            self.scalar("SELECT to_regnamespace('quantumguard') IS NOT NULL")
        )

    def test_failed_transaction_preserves_only_previously_committed_data(self) -> None:
        command.upgrade(self.config, "head")
        with self.database.engine.begin() as connection:
            connection.execute(
                text(
                    "CREATE TABLE quantumguard.transaction_probe (id integer PRIMARY KEY)"
                )
            )
        self.addCleanup(self.drop_transaction_probe)
        with self.database.transaction() as session:
            session.execute(
                text("INSERT INTO quantumguard.transaction_probe VALUES (1)")
            )
        with self.assertRaises(IntegrityError), self.database.transaction() as session:
            session.execute(
                text("INSERT INTO quantumguard.transaction_probe VALUES (2)")
            )
            session.execute(
                text("INSERT INTO quantumguard.transaction_probe VALUES (1)")
            )
        self.assertEqual(
            self.scalar(
                "SELECT array_agg(id ORDER BY id) FROM quantumguard.transaction_probe"
            ),
            [1],
        )

    def drop_transaction_probe(self) -> None:
        with self.database.engine.begin() as connection:
            connection.execute(text("DROP TABLE quantumguard.transaction_probe"))
