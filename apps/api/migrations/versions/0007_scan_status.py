"""Expose tenant-scoped scan status and unexpired report summaries to the API."""

from alembic import op

revision = "0007_scan_status"
down_revision = "0006_scan_dispatch"

ORGANIZATION = "nullif(current_setting('qg.organization', true), '')::uuid"


def upgrade() -> None:
    op.execute(
        "ALTER TABLE quantumguard.scan_runs ADD COLUMN evidence_expires_at timestamptz"
    )
    # Backfill as the table owner under the migration's DDL locks.
    for table in ("scan_runs", "scan_reports"):
        op.execute(f"ALTER TABLE quantumguard.{table} NO FORCE ROW LEVEL SECURITY")
    op.execute("""UPDATE quantumguard.scan_runs AS run SET evidence_expires_at = report.expires_at
        FROM quantumguard.scan_reports AS report
        WHERE (run.organization_id, run.scan_id) = (report.organization_id, report.scan_id)""")
    for table in ("scan_runs", "scan_reports"):
        op.execute(f"ALTER TABLE quantumguard.{table} FORCE ROW LEVEL SECURITY")
    op.execute("""ALTER TABLE quantumguard.scan_runs ADD CONSTRAINT scan_run_evidence_deadline
        CHECK ((status IN ('completed', 'partial')) = (evidence_expires_at IS NOT NULL))""")
    op.execute("""ALTER TABLE quantumguard.scan_reports
        ADD COLUMN summary jsonb GENERATED ALWAYS AS (report - ARRAY['evidence', 'snapshot_id', 'status']) STORED,
        ADD COLUMN evidence_count integer GENERATED ALWAYS AS (jsonb_array_length(report -> 'evidence')) STORED""")

    op.execute(f"""CREATE POLICY scan_api_status ON quantumguard.scan_runs FOR SELECT TO quantumguard_api
        USING (organization_id = {ORGANIZATION})""")
    op.execute(
        "GRANT SELECT (organization_id, scan_id, evidence_expires_at) ON quantumguard.scan_runs TO quantumguard_api"
    )
    op.execute(f"""CREATE POLICY scan_api_summary ON quantumguard.scan_reports FOR SELECT TO quantumguard_api
        USING (organization_id = {ORGANIZATION} AND expires_at > statement_timestamp())""")
    op.execute("""GRANT SELECT (organization_id, scan_id, input_manifest_digest, processed_manifest_digest, summary, evidence_count)
        ON quantumguard.scan_reports TO quantumguard_api""")


def downgrade() -> None:
    op.execute("DROP POLICY scan_api_summary ON quantumguard.scan_reports")
    op.execute("""REVOKE SELECT (organization_id, scan_id, input_manifest_digest, processed_manifest_digest, summary, evidence_count)
        ON quantumguard.scan_reports FROM quantumguard_api""")
    op.execute(
        "ALTER TABLE quantumguard.scan_reports DROP COLUMN summary, DROP COLUMN evidence_count"
    )
    op.execute("DROP POLICY scan_api_status ON quantumguard.scan_runs")
    op.execute(
        "REVOKE SELECT (organization_id, scan_id, evidence_expires_at) ON quantumguard.scan_runs FROM quantumguard_api"
    )
    op.execute(
        "ALTER TABLE quantumguard.scan_runs DROP CONSTRAINT scan_run_evidence_deadline, DROP COLUMN evidence_expires_at"
    )
