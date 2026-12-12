"""Seed a published CBOM and reassessed lab remediation for browser tests."""

import json
import os

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text

from app.database import Database
from app.main import create_app
from app.provision import configure_runtime, configure_scan_worker, create_organization
from app.settings import Settings
from integration.remediation_console_fixture import OPERATOR_EMAIL, seed, sign_in


def main() -> None:
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        raise ValueError("The evidence fixture requires disposable PostgreSQL.")
    configure_runtime(settings)
    configure_scan_worker(settings)
    owner = Database(settings)
    try:
        fixture = seed(owner, settings)
        with owner.transaction() as session:
            remediation = (
                session.execute(
                    text("""
                    SELECT id, organization_id FROM quantumguard.remediations
                    WHERE approval_id = :approval
                """),
                    {"approval": fixture["reassessApprovalId"]},
                )
                .mappings()
                .one()
            )
            operator = session.scalar(
                text("SELECT id FROM quantumguard.users WHERE email = :email"),
                {"email": OPERATOR_EMAIL},
            )
            create_organization(session, "Z Other evidence workspace", operator)
        runtime = settings.model_copy(
            update={
                "db_user": "quantumguard_api",
                "db_password": SecretStr(os.environ["QG_RUNTIME_DB_PASSWORD"]),
            }
        )
        with TestClient(create_app(runtime)) as client:
            headers = sign_in(
                client,
                runtime,
                OPERATOR_EMAIL,
                os.environ["QG_COPILOT_PASSWORD"],
                remediation["organization_id"],
            )
            assessed = client.post(
                f"/api/v1/remediations/{remediation['id']}/reassessment",
                headers=headers,
            )
            assessed.raise_for_status()
            cbom_id = assessed.json()["reassessment"]["to_version_id"]
            seeded = client.post(
                f"/api/v1/artifacts/{cbom_id}/sign",
                headers=headers,
                json={"subject_kind": "cbom_export"},
            )
            seeded.raise_for_status()
            corrupted_id = seeded.json()["id"]
        # Keep the manifest readable while the stored payload fails its signed digest.
        with owner.transaction() as session:
            session.execute(
                text(
                    "ALTER TABLE quantumguard.signed_artifact_payloads DISABLE TRIGGER signed_evidence_append_only"
                )
            )
            session.execute(
                text("""
                UPDATE quantumguard.signed_artifact_payloads
                SET payload = :body, size_bytes = octet_length(:body),
                    sha256 = 'sha256:' || encode(sha256(:body), 'hex')
                WHERE organization_id = :org AND signed_artifact_id = :id
            """),
                {
                    "body": b"synthetic damaged payload",
                    "org": remediation["organization_id"],
                    "id": corrupted_id,
                },
            )
            session.execute(
                text(
                    "ALTER TABLE quantumguard.signed_artifact_payloads ENABLE TRIGGER signed_evidence_append_only"
                )
            )
        print(
            json.dumps(
                {
                    "cbomId": cbom_id,
                    "remediationId": str(remediation["id"]),
                    "approvalId": fixture["reassessApprovalId"],
                    "corruptedId": corrupted_id,
                }
            )
        )
    finally:
        owner.engine.dispose()


if __name__ == "__main__":
    main()
