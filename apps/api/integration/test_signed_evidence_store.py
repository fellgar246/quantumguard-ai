"""Exercise B24 signed evidence persistence, signing, trust and verification in PostgreSQL."""

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.evidence.trust import (
    DEFAULT_LOCAL_MOCK_KEY_ID,
    TrustedKey,
    TrustedKeyRegistry,
)
from app.main import create_app
from app.provision import create_user
from integration.test_scan_evidence import ScanEvidenceTestCase, algorithm_observation
from integration.test_scan_jobs import ADMIN_EMAIL, ANALYST_EMAIL

VIEWER_EMAIL = "evidence-viewer@fixture.example"
ARTIFACTS_PATH = "/api/v1/artifacts"


class SignedEvidenceStoreTests(ScanEvidenceTestCase):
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
        self.analyst_client = self.signed_in(ANALYST_EMAIL, organization_id=org)
        self.viewer_client = self.signed_in(VIEWER_EMAIL, organization_id=org)
        self.beta_admin = self.signed_in(ADMIN_EMAIL, organization_id=self.beta.organization_id)
        self._scan_line = 1

    def _publish_cbom(
        self, client: TestClient, headers: dict[str, str], *, algorithm: str = "rsa"
    ) -> str:
        line = self._scan_line
        self._scan_line += 1
        obs = algorithm_observation(line) | {"algorithm_id": algorithm}
        scan_path = self.publish(self.alpha, self.alpha_grant, [obs])
        res = client.post(
            f"{scan_path}/cbom-versions",
            headers=headers,
        )
        self.assertEqual(res.status_code, 201, res.text)
        cbom_id: str = res.json()["id"]
        return cbom_id

    def test_sign_verify_list_detail_and_require_real_rejection(self) -> None:
        client, headers = self.admin_client
        cbom_id = self._publish_cbom(client, headers)

        # Sign the published CBOM export with the default active simulated key
        sign_res = client.post(
            f"{ARTIFACTS_PATH}/{cbom_id}/sign",
            headers=headers,
            json={"subject_kind": "cbom_export"},
        )
        self.assertEqual(sign_res.status_code, 201, sign_res.text)
        signed = sign_res.json()
        signed_id = signed["id"]
        self.assertEqual(
            sign_res.headers["location"], f"{ARTIFACTS_PATH}/{signed_id}"
        )
        self.assertEqual(signed["mode"], "simulated")
        self.assertEqual(signed["provider"], "mock")
        self.assertEqual(signed["algorithm"], "MOCK_HMAC_SHA256")
        self.assertEqual(signed["key_id"], DEFAULT_LOCAL_MOCK_KEY_ID)
        self.assertEqual(signed["subject"]["kind"], "cbom_export")
        self.assertEqual(signed["subject"]["object_id"], cbom_id)
        self.assertEqual(len(signed["artifacts"]), 1)
        self.assertEqual(signed["artifacts"][0]["id"], "cbom-export")

        # Verify stored artifact (simulated allowed -> verified_simulated, never verified_pqc)
        verify_res = client.post(
            f"{ARTIFACTS_PATH}/{signed_id}/verify",
            headers=headers,
            json={"require_real": False},
        )
        self.assertEqual(verify_res.status_code, 200, verify_res.text)
        verified = verify_res.json()
        self.assertEqual(verified["status"], "verified_simulated")
        self.assertTrue(verified["verified"])
        self.assertFalse(verified["verified_pqc"])
        self.assertEqual(verified["reason"], "ok_simulated")
        self.assertEqual(verified["key_status"], "active")
        self.assertEqual(len(verified["artifact_checks"]), 1)
        self.assertTrue(verified["artifact_checks"][0]["matched"])

        # Require real signature -> fail closed with simulated_rejected
        real_req_res = client.post(
            f"{ARTIFACTS_PATH}/{signed_id}/verify",
            headers=headers,
            json={"require_real": True},
        )
        self.assertEqual(real_req_res.status_code, 200, real_req_res.text)
        real_req = real_req_res.json()
        self.assertEqual(real_req["status"], "simulated_rejected")
        self.assertEqual(real_req["reason"], "simulated_not_allowed")
        self.assertFalse(real_req["verified"])
        self.assertFalse(real_req["verified_pqc"])

        # List and detail endpoints
        list_res = client.get(
            f"{ARTIFACTS_PATH}?application_id={signed['application_id']}&subject_kind=cbom_export",
            headers=headers,
        )
        self.assertEqual(list_res.status_code, 200, list_res.text)
        page = list_res.json()
        self.assertEqual(len(page["items"]), 1)
        self.assertEqual(page["items"][0]["id"], signed_id)
        self.assertIsNone(page["next_cursor"])

        detail_res = client.get(f"{ARTIFACTS_PATH}/{signed_id}", headers=headers)
        self.assertEqual(detail_res.status_code, 200, detail_res.text)
        self.assertEqual(detail_res.json()["manifest_sha256"], signed["manifest_sha256"])

        # Audit events recorded
        with self.owner.transaction() as session:
            events = session.execute(
                text("""
                    SELECT event_type, outcome
                    FROM quantumguard.audit_events
                    WHERE organization_id = :org AND resource_id = :res
                    ORDER BY occurred_at ASC
                """),
                {"org": self.alpha.organization_id, "res": UUID(signed_id)},
            ).mappings().all()
        self.assertEqual(
            [(e["event_type"], e["outcome"]) for e in events],
            [
                ("artifact.signed", "success"),
                ("artifact.verified", "success"),
                ("artifact.verified", "denied"),
            ],
        )

    def test_roles_tenant_isolation_and_cursor_pagination(self) -> None:
        admin_client, admin_headers = self.admin_client
        viewer_client, viewer_headers = self.viewer_client
        beta_client, beta_headers = self.beta_admin

        cbom_1 = self._publish_cbom(admin_client, admin_headers, algorithm="rsa")
        cbom_2 = self._publish_cbom(admin_client, admin_headers, algorithm="md5")

        # Viewer cannot sign
        denied_sign = viewer_client.post(
            f"{ARTIFACTS_PATH}/{cbom_1}/sign",
            headers=viewer_headers,
            json={"subject_kind": "cbom_export"},
        )
        self.assertEqual(denied_sign.status_code, 403, denied_sign.text)

        # Admin signs both CBOMs
        s1 = admin_client.post(
            f"{ARTIFACTS_PATH}/{cbom_1}/sign",
            headers=admin_headers,
            json={"subject_kind": "cbom_export"},
        )
        s2 = admin_client.post(
            f"{ARTIFACTS_PATH}/{cbom_2}/sign",
            headers=admin_headers,
            json={"subject_kind": "cbom_export"},
        )
        self.assertEqual(s1.status_code, 201, s1.text)
        self.assertEqual(s2.status_code, 201, s2.text)
        id1, id2 = s1.json()["id"], s2.json()["id"]

        # Viewer CAN read list, detail and verify
        v_list = viewer_client.get(f"{ARTIFACTS_PATH}?limit=1", headers=viewer_headers)
        self.assertEqual(v_list.status_code, 200, v_list.text)
        p1 = v_list.json()
        self.assertEqual(len(p1["items"]), 1)
        self.assertEqual(p1["items"][0]["id"], id2)
        self.assertIsNotNone(p1["next_cursor"])

        v_list_2 = viewer_client.get(
            f"{ARTIFACTS_PATH}?limit=1&cursor={p1['next_cursor']}",
            headers=viewer_headers,
        )
        self.assertEqual(v_list_2.status_code, 200, v_list_2.text)
        p2 = v_list_2.json()
        self.assertEqual(len(p2["items"]), 1)
        self.assertEqual(p2["items"][0]["id"], id1)
        self.assertIsNone(p2["next_cursor"])

        v_verify = viewer_client.post(
            f"{ARTIFACTS_PATH}/{id1}/verify",
            headers=viewer_headers,
            json={"require_real": False},
        )
        self.assertEqual(v_verify.status_code, 200, v_verify.text)
        self.assertEqual(v_verify.json()["status"], "verified_simulated")

        # Foreign organization (beta) sees nothing and gets 404 on detail/sign/verify
        beta_list = beta_client.get(ARTIFACTS_PATH, headers=beta_headers)
        self.assertEqual(beta_list.status_code, 200)
        self.assertEqual(beta_list.json()["items"], [])

        self.assertEqual(
            beta_client.get(f"{ARTIFACTS_PATH}/{id1}", headers=beta_headers).status_code,
            404,
        )
        self.assertEqual(
            beta_client.post(
                f"{ARTIFACTS_PATH}/{cbom_1}/sign",
                headers=beta_headers,
                json={"subject_kind": "cbom_export"},
            ).status_code,
            404,
        )
        self.assertEqual(
            beta_client.post(
                f"{ARTIFACTS_PATH}/{id1}/verify",
                headers=beta_headers,
                json={"require_real": False},
            ).status_code,
            404,
        )

    def test_key_lifecycle_retirement_revocation_and_kms_unavailable(self) -> None:
        admin_client, admin_headers = self.admin_client
        cbom_id = self._publish_cbom(admin_client, admin_headers)

        # Sign while mock:local-sim-v1 is active
        sign_res = admin_client.post(
            f"{ARTIFACTS_PATH}/{cbom_id}/sign",
            headers=admin_headers,
            json={"subject_kind": "cbom_export", "key_id": DEFAULT_LOCAL_MOCK_KEY_ID},
        )
        self.assertEqual(sign_res.status_code, 201, sign_res.text)
        signed_id = sign_res.json()["id"]

        # Switch registry: mark key retired + add a real KMS key
        retired_registry = TrustedKeyRegistry(
            (
                TrustedKey(
                    key_id=DEFAULT_LOCAL_MOCK_KEY_ID,
                    provider="mock",
                    mode="simulated",
                    algorithm="MOCK_HMAC_SHA256",
                    status="retired",
                    created_at=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
                    retired_at=datetime(2026, 12, 11, 0, 0, tzinfo=UTC),
                ),
                TrustedKey(
                    key_id="kms:eu-central-1:ml-dsa-65-v1",
                    provider="aws_kms",
                    mode="real",
                    algorithm="ML_DSA_65",
                    status="active",
                    public_key_sha256="sha256:" + "a" * 64,
                    created_at=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
                ),
            )
        )
        cast(FastAPI, admin_client.app).state.evidence_trusted_keys = retired_registry

        # Retired key cannot sign new artifacts
        res_retired_sign = admin_client.post(
            f"{ARTIFACTS_PATH}/{cbom_id}/sign",
            headers=admin_headers,
            json={"subject_kind": "cbom_export", "key_id": DEFAULT_LOCAL_MOCK_KEY_ID},
        )
        self.assertEqual(res_retired_sign.status_code, 409)
        self.assertEqual(res_retired_sign.json()["code"], "key_not_active")

        # Retired key CAN still verify previously signed historical artifact
        res_retired_verify = admin_client.post(
            f"{ARTIFACTS_PATH}/{signed_id}/verify",
            headers=admin_headers,
            json={"require_real": False},
        )
        self.assertEqual(res_retired_verify.status_code, 200)
        self.assertEqual(res_retired_verify.json()["status"], "verified_simulated")
        self.assertEqual(res_retired_verify.json()["key_status"], "retired")

        # Real KMS key returns 503 signing_provider_unavailable offline
        res_kms = admin_client.post(
            f"{ARTIFACTS_PATH}/{cbom_id}/sign",
            headers=admin_headers,
            json={"subject_kind": "cbom_export", "key_id": "kms:eu-central-1:ml-dsa-65-v1"},
        )
        self.assertEqual(res_kms.status_code, 503)
        self.assertEqual(res_kms.json()["code"], "signing_provider_unavailable")

        # Unknown key returns 422 key_unknown
        res_unknown = admin_client.post(
            f"{ARTIFACTS_PATH}/{cbom_id}/sign",
            headers=admin_headers,
            json={"subject_kind": "cbom_export", "key_id": "mock:does-not-exist"},
        )
        self.assertEqual(res_unknown.status_code, 422)
        self.assertEqual(res_unknown.json()["code"], "key_unknown")

        # Revoke the key: verification now fails closed with untrusted_key / key_revoked
        revoked_registry = TrustedKeyRegistry(
            (
                TrustedKey(
                    key_id=DEFAULT_LOCAL_MOCK_KEY_ID,
                    provider="mock",
                    mode="simulated",
                    algorithm="MOCK_HMAC_SHA256",
                    status="revoked",
                    created_at=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
                    revoked_at=datetime(2026, 12, 11, 12, 0, tzinfo=UTC),
                ),
            )
        )
        cast(FastAPI, admin_client.app).state.evidence_trusted_keys = revoked_registry
        res_revoked = admin_client.post(
            f"{ARTIFACTS_PATH}/{signed_id}/verify",
            headers=admin_headers,
            json={"require_real": False},
        )
        self.assertEqual(res_revoked.status_code, 200)
        self.assertEqual(res_revoked.json()["status"], "untrusted_key")
        self.assertEqual(res_revoked.json()["reason"], "key_revoked")
        self.assertFalse(res_revoked.json()["verified"])

    def test_append_only_triggers_and_tamper_detection_on_verify(self) -> None:
        admin_client, admin_headers = self.admin_client
        cbom_id = self._publish_cbom(admin_client, admin_headers)
        signed = admin_client.post(
            f"{ARTIFACTS_PATH}/{cbom_id}/sign",
            headers=admin_headers,
            json={"subject_kind": "cbom_export"},
        ).json()
        signed_id = UUID(signed["id"])

        # Append-only trigger blocks UPDATE/DELETE even for owner
        with self.assertRaises(DBAPIError), self.owner.transaction() as session:
            session.execute(
                text("DELETE FROM quantumguard.signed_artifacts WHERE id = :id"),
                {"id": signed_id},
            )

        # Simulate storage corruption on detached signature_bytes (disabling trigger as superuser)
        with self.owner.transaction() as session:
            session.execute(
                text("ALTER TABLE quantumguard.artifact_signatures DISABLE TRIGGER signed_evidence_append_only")
            )
            row = session.execute(
                text("""
                    SELECT signature_bytes FROM quantumguard.artifact_signatures
                    WHERE organization_id = :org AND signed_artifact_id = :id
                """),
                {"org": self.alpha.organization_id, "id": signed_id},
            ).scalar_one()
            sig_doc: dict[str, Any] = json.loads(bytes(row))
            raw_sig = bytearray(base64.b64decode(sig_doc["signature_b64"]))
            raw_sig[0] ^= 0xFF
            sig_doc["signature_b64"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
            session.execute(
                text("""
                    UPDATE quantumguard.artifact_signatures
                    SET signature_bytes = :bytes
                    WHERE organization_id = :org AND signed_artifact_id = :id
                """),
                {
                    "bytes": json.dumps(sig_doc).encode("utf-8"),
                    "org": self.alpha.organization_id,
                    "id": signed_id,
                },
            )
            session.execute(
                text("ALTER TABLE quantumguard.artifact_signatures ENABLE TRIGGER signed_evidence_append_only")
            )

        tampered_res = admin_client.post(
            f"{ARTIFACTS_PATH}/{signed_id}/verify",
            headers=admin_headers,
            json={"require_real": False},
        )
        self.assertEqual(tampered_res.status_code, 200)
        self.assertEqual(tampered_res.json()["status"], "invalid")
        self.assertEqual(tampered_res.json()["reason"], "signature_invalid")
        self.assertFalse(tampered_res.json()["verified"])

    def test_valid_signed_bundle_cannot_verify_under_another_record(self) -> None:
        client, headers = self.admin_client
        cbom_id = self._publish_cbom(client, headers)
        sign_path = f"{ARTIFACTS_PATH}/{cbom_id}/sign"
        original = client.post(
            sign_path, headers=headers, json={"subject_kind": "cbom_export"}
        )
        other = client.post(
            sign_path, headers=headers, json={"subject_kind": "cbom_export"}
        )
        self.assertEqual(original.status_code, 201, original.text)
        self.assertEqual(other.status_code, 201, other.text)
        original_id = UUID(original.json()["id"])
        other_id = UUID(other.json()["id"])
        other_result = client.post(
            f"{ARTIFACTS_PATH}/{other_id}/verify", headers=headers, json={}
        )
        self.assertEqual(other_result.json()["status"], "verified_simulated")

        # Emulate a misbound bundle in disposable storage. Both records cover the
        # same CBOM bytes, so digest and signature checks alone would pass.
        keys = {
            "org": self.alpha.organization_id,
            "original": original_id,
            "other": other_id,
        }
        with self.owner.transaction() as session:
            session.execute(
                text(
                    "ALTER TABLE quantumguard.signed_artifacts DISABLE TRIGGER signed_evidence_append_only"
                )
            )
            session.execute(
                text(
                    "ALTER TABLE quantumguard.artifact_signatures DISABLE TRIGGER signed_evidence_append_only"
                )
            )
            session.execute(
                text("""
                UPDATE quantumguard.signed_artifacts AS a
                SET manifest_bytes = b.manifest_bytes, manifest_sha256 = b.manifest_sha256,
                    manifest_bytes_length = b.manifest_bytes_length
                FROM quantumguard.signed_artifacts AS b
                WHERE (a.organization_id, a.id) = (:org, :original)
                  AND (b.organization_id, b.id) = (:org, :other)
            """),
                keys,
            )
            session.execute(
                text("""
                UPDATE quantumguard.artifact_signatures AS a
                SET signature_bytes = b.signature_bytes, manifest_sha256 = b.manifest_sha256
                FROM quantumguard.artifact_signatures AS b
                WHERE (a.organization_id, a.signed_artifact_id) = (:org, :original)
                  AND (b.organization_id, b.signed_artifact_id) = (:org, :other)
            """),
                keys,
            )
            session.execute(
                text(
                    "ALTER TABLE quantumguard.signed_artifacts ENABLE TRIGGER signed_evidence_append_only"
                )
            )
            session.execute(
                text(
                    "ALTER TABLE quantumguard.artifact_signatures ENABLE TRIGGER signed_evidence_append_only"
                )
            )

        detail = client.get(f"{ARTIFACTS_PATH}/{original_id}", headers=headers)
        self.assertEqual(detail.status_code, 409, detail.text)
        self.assertEqual(detail.json()["code"], "manifest_record_mismatch")
        result = client.post(
            f"{ARTIFACTS_PATH}/{original_id}/verify", headers=headers, json={}
        )
        self.assertEqual(result.status_code, 200, result.text)
        body = result.json()
        self.assertEqual(body["status"], "invalid")
        self.assertEqual(body["reason"], "manifest_record_mismatch")
        self.assertFalse(body["verified"])
        self.assertFalse(body["verified_pqc"])
        self.assertIsNone(body["manifest_id"])

    def test_expired_cbom_returns_410_and_missing_remediation_returns_404(self) -> None:
        admin_client, admin_headers = self.admin_client
        cbom_id = self._publish_cbom(admin_client, admin_headers)

        # Force CBOM expiration in DB
        with self.owner.transaction() as session:
            session.execute(
                text("""
                    UPDATE quantumguard.cbom_versions
                    SET expires_at = published_at + interval '1 second'
                    WHERE organization_id = :org AND id = :id
                """),
                {"org": self.alpha.organization_id, "id": UUID(cbom_id)},
            )
            # Ensure now > expires_at by moving published_at & expires_at into the past
            past = datetime.now(UTC) - timedelta(days=2)
            session.execute(
                text("""
                    UPDATE quantumguard.cbom_versions
                    SET published_at = :p, expires_at = :e, marker_expires_at = :e
                    WHERE organization_id = :org AND id = :id
                """),
                {
                    "p": past - timedelta(hours=1),
                    "e": past,
                    "org": self.alpha.organization_id,
                    "id": UUID(cbom_id),
                },
            )

        expired = admin_client.post(
            f"{ARTIFACTS_PATH}/{cbom_id}/sign",
            headers=admin_headers,
            json={"subject_kind": "cbom_export"},
        )
        self.assertEqual(expired.status_code, 410)
        self.assertEqual(expired.json()["code"], "evidence_expired")

        missing_rem = admin_client.post(
            f"{ARTIFACTS_PATH}/{uuid4()}/sign",
            headers=admin_headers,
            json={"subject_kind": "remediation_reassessment"},
        )
        self.assertEqual(missing_rem.status_code, 404)

    def test_unreadable_trusted_keys_file_fails_closed(self) -> None:
        bad_settings = self.runtime_settings.model_copy(
            update={"evidence_trusted_keys_file": Path("/nonexistent/keys.json")}
        )
        app = create_app(bad_settings)
        self.assertEqual(app.state.evidence_trusted_keys.keys(), ())
