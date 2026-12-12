"""Offline botocore Stubber tests for B24 KMS ML-DSA-65 and private S3 adapters."""

import base64
from datetime import UTC, datetime
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from botocore.exceptions import ReadTimeoutError  # type: ignore[import-untyped]
from botocore.session import get_session  # type: ignore[import-untyped]
from botocore.stub import Stubber  # type: ignore[import-untyped]

from app.evidence.contracts import (
    ArtifactDescriptor,
    ManifestSigner,
    ManifestSizeError,
    canonical_manifest_bytes,
    parse_manifest,
)
from app.evidence.signing import verify_signed_evidence
from app.evidence.trust import KeyTrustError, TrustedKey, TrustedKeyRegistry
from app.integrations.kms_s3_config import KmsSettings, S3EvidenceSettings
from app.integrations.kms_signer import (
    KMS_KEY_SPEC,
    KMS_MESSAGE_TYPE,
    KMS_SIGNING_ALGORITHM,
    KmsEvidenceSigner,
    KmsProviderError,
    new_kms_client,
    preflight_kms_key,
)
from app.integrations.s3_evidence import (
    PrivateS3EvidenceStore,
    S3EvidenceError,
    new_s3_client,
)
from app.settings import Settings

FIXTURES = Path(__file__).parent / "fixtures" / "evidence"
MANIFEST_RAW = (FIXTURES / "manifest.v1.json").read_bytes()
ARTIFACTS: dict[str, bytes] = {
    "cbom-diff": (FIXTURES / "artifacts" / "cbom-diff.v1.json").read_bytes(),
    "lab-patch": (FIXTURES / "artifacts" / "lab-patch.v1.diff").read_bytes(),
    "reassessment-summary": (
        FIXTURES / "artifacts" / "reassessment-summary.v1.json"
    ).read_bytes(),
}
KMS_ARN = "arn:aws:kms:eu-central-1:111122223333:key/12345678-1234-4123-8123-1234567890ab"
SYNTHETIC_PUBKEY = b"synthetic-mldsa65-public-key-der-bytes"
SYNTHETIC_PUBKEY_SHA256 = "sha256:" + sha256(SYNTHETIC_PUBKEY).hexdigest()
SYNTHETIC_SIG = b"synthetic-mldsa65-raw-signature-bytes"

CLOUD_KMS_S3_ENV = {
    "APP_ENV": "cloud-dev",
    "AWS_ENABLED": "true",
    "AWS_REGION": "eu-central-1",
    "KMS_ENABLED": "true",
    "KMS_KEY_ID": KMS_ARN,
    "S3_ENABLED": "true",
    "S3_EVIDENCE_BUCKET": "qg-evidence-private-dev",
    "S3_EVIDENCE_PREFIX": "evidence/v1",
    "S3_SSE_KMS_KEY_ID": KMS_ARN,
}


class KmsAndS3EvidenceTests(TestCase):
    def _kms_client(self, region: str = "eu-central-1") -> Any:
        session = get_session()
        session.set_credentials("local-key", "local-secret", "local-token")
        with (
            patch("app.integrations.kms_signer.get_session", return_value=session),
            patch.dict("os.environ", {"AWS_ENDPOINT_URL_KMS": "http://override.invalid"}),
        ):
            client = new_kms_client(region)
        self.addCleanup(client.close)
        return client

    def _s3_client(self, region: str = "eu-central-1") -> Any:
        session = get_session()
        session.set_credentials("local-key", "local-secret", "local-token")
        with (
            patch("app.integrations.s3_evidence.get_session", return_value=session),
            patch.dict("os.environ", {"AWS_ENDPOINT_URL_S3": "http://override.invalid"}),
        ):
            client = new_s3_client(region)
        self.addCleanup(client.close)
        return client

    def _real_manifest_and_registry(self) -> tuple[Any, TrustedKeyRegistry]:
        base = parse_manifest(MANIFEST_RAW)
        real_manifest = base.model_copy(
            update={
                "signer": ManifestSigner(
                    key_id=KMS_ARN,
                    provider="aws_kms",
                    mode="real",
                    algorithm="ML_DSA_65",
                )
            }
        )
        registry = TrustedKeyRegistry(
            (
                TrustedKey(
                    key_id=KMS_ARN,
                    provider="aws_kms",
                    mode="real",
                    algorithm="ML_DSA_65",
                    status="active",
                    public_key_sha256=SYNTHETIC_PUBKEY_SHA256,
                    created_at=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
                ),
            )
        )
        return real_manifest, registry

    def test_dual_flag_gating_and_config_validation(self) -> None:
        # Local defaults keep KMS and S3 disabled
        local = Settings.from_env({})
        self.assertFalse(local.kms_enabled)
        self.assertIsNone(local.kms)
        self.assertFalse(local.s3_enabled)
        self.assertIsNone(local.s3_evidence)

        # Both AWS_ENABLED and feature flag must be true
        for aws, kms, s3 in (
            ("false", "true", "true"),
            ("true", "false", "false"),
        ):
            parsed = Settings.from_env(
                CLOUD_KMS_S3_ENV
                | {"AWS_ENABLED": aws, "KMS_ENABLED": kms, "S3_ENABLED": s3}
            )
            self.assertIsNone(parsed.kms)
            self.assertIsNone(parsed.s3_evidence)

        # Valid cloud-dev config loads both
        cloud = Settings.from_env(CLOUD_KMS_S3_ENV)
        assert cloud.kms is not None and cloud.s3_evidence is not None
        self.assertEqual(cloud.kms.key_id, KMS_ARN)
        self.assertEqual(cloud.kms.signing_algorithm, KMS_SIGNING_ALGORITHM)
        self.assertEqual(cloud.kms.message_type, KMS_MESSAGE_TYPE)
        self.assertEqual(cloud.s3_evidence.bucket, "qg-evidence-private-dev")

        # Invalid combinations fail closed
        for bad in (
            {"APP_ENV": "local"},
            {"AWS_REGION": "us-east-1"},  # does not match KMS_ARN region eu-central-1
            {"KMS_KEY_ID": "alias/not-an-arn"},
            {"S3_EVIDENCE_BUCKET": "192.168.1.1"},
            {"S3_EVIDENCE_PREFIX": "../escape"},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Settings.from_env(CLOUD_KMS_S3_ENV | bad)

    def test_kms_preflight_validates_mldsa65_and_rejects_other_specs(self) -> None:
        settings = KmsSettings(region="eu-central-1", key_id=KMS_ARN)

        # Positive preflight
        client = self._kms_client()
        with Stubber(client) as stub:
            stub.add_response(
                "get_public_key",
                {
                    "KeyId": KMS_ARN,
                    "PublicKey": SYNTHETIC_PUBKEY,
                    "KeySpec": KMS_KEY_SPEC,
                    "KeyUsage": "SIGN_VERIFY",
                    "SigningAlgorithms": [KMS_SIGNING_ALGORITHM],
                },
                {"KeyId": KMS_ARN},
            )
            result = preflight_kms_key(settings, client_factory=lambda _: client)
            stub.assert_no_pending_responses()
        self.assertEqual(result.key_spec, "ML_DSA_65")
        self.assertEqual(result.public_key_sha256, SYNTHETIC_PUBKEY_SHA256)

        # Reject non-ML-DSA key spec (e.g. RSA_2048)
        client_rsa = self._kms_client()
        with Stubber(client_rsa) as stub:
            stub.add_response(
                "get_public_key",
                {
                    "KeyId": KMS_ARN,
                    "PublicKey": SYNTHETIC_PUBKEY,
                    "KeySpec": "RSA_2048",
                    "KeyUsage": "SIGN_VERIFY",
                    "SigningAlgorithms": ["RSASSA_PSS_SHA_256"],
                },
                {"KeyId": KMS_ARN},
            )
            with self.assertRaises(KmsProviderError) as exc:
                preflight_kms_key(settings, client_factory=lambda _: client_rsa)
            self.assertEqual(exc.exception.code, "kms_unsupported_key_spec")

    def test_kms_raw_sign_and_verify_pqc_invalid_and_provider_error(self) -> None:
        settings = KmsSettings(region="eu-central-1", key_id=KMS_ARN)
        real_manifest, registry = self._real_manifest_and_registry()
        canonical = canonical_manifest_bytes(real_manifest)

        # 1. Sign exact canonical RAW bytes with ML_DSA_SHAKE_256
        sign_client = self._kms_client()
        with Stubber(sign_client) as stub:
            stub.add_response(
                "sign",
                {
                    "KeyId": KMS_ARN,
                    "Signature": SYNTHETIC_SIG,
                    "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
                },
                {
                    "KeyId": KMS_ARN,
                    "Message": canonical,
                    "MessageType": "RAW",
                    "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
                },
            )
            signer = KmsEvidenceSigner(settings, client_factory=lambda _: sign_client)
            detached = signer.sign(
                real_manifest,
                registry,
                signed_at=datetime(2026, 12, 11, 12, 5, 1, tzinfo=UTC),
            )
            stub.assert_no_pending_responses()
        self.assertEqual(detached.provider, "aws_kms")
        self.assertEqual(detached.mode, "real")
        self.assertEqual(detached.algorithm, "ML_DSA_65")

        # 2. Positive verification -> verified_pqc=True
        verify_client = self._kms_client()
        with Stubber(verify_client) as stub:
            stub.add_response(
                "verify",
                {
                    "KeyId": KMS_ARN,
                    "SignatureValid": True,
                    "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
                },
                {
                    "KeyId": KMS_ARN,
                    "Message": canonical,
                    "MessageType": "RAW",
                    "Signature": SYNTHETIC_SIG,
                    "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
                },
            )
            verifier = KmsEvidenceSigner(settings, client_factory=lambda _: verify_client)
            outcome = verify_signed_evidence(
                manifest_raw=real_manifest.model_dump_json(),
                signature_raw=detached.model_dump_json(),
                artifacts=ARTIFACTS,
                registry=registry,
                require_real=True,
                real_verifier=verifier,
            )
            stub.assert_no_pending_responses()
        self.assertEqual(outcome.status, "verified_pqc")
        self.assertTrue(outcome.verified)
        self.assertTrue(outcome.verified_pqc)
        self.assertEqual(outcome.reason, "ok_pqc")

        # 3. KMSInvalidSignatureException -> invalid / signature_invalid
        bad_client = self._kms_client()
        with Stubber(bad_client) as stub:
            stub.add_client_error(
                "verify",
                service_error_code="KMSInvalidSignatureException",
                service_message="Signature does not match.",
                http_status_code=400,
                expected_params={
                    "KeyId": KMS_ARN,
                    "Message": canonical,
                    "MessageType": "RAW",
                    "Signature": SYNTHETIC_SIG,
                    "SigningAlgorithm": KMS_SIGNING_ALGORITHM,
                },
            )
            verifier_bad = KmsEvidenceSigner(settings, client_factory=lambda _: bad_client)
            bad_outcome = verify_signed_evidence(
                manifest_raw=real_manifest.model_dump_json(),
                signature_raw=detached.model_dump_json(),
                artifacts=ARTIFACTS,
                registry=registry,
                require_real=True,
                real_verifier=verifier_bad,
            )
            stub.assert_no_pending_responses()
        self.assertEqual(bad_outcome.status, "invalid")
        self.assertEqual(bad_outcome.reason, "signature_invalid")
        self.assertFalse(bad_outcome.verified)
        self.assertFalse(bad_outcome.verified_pqc)

        # 4. Tampered artifact fails BEFORE calling KMS Verify
        tampered = dict(ARTIFACTS)
        tampered["cbom-diff"] = ARTIFACTS["cbom-diff"] + b" "
        untouched_client = self._kms_client()
        with Stubber(untouched_client) as stub:
            verifier_untouched = KmsEvidenceSigner(
                settings, client_factory=lambda _: untouched_client
            )
            tamper_outcome = verify_signed_evidence(
                manifest_raw=real_manifest.model_dump_json(),
                signature_raw=detached.model_dump_json(),
                artifacts=tampered,
                registry=registry,
                require_real=True,
                real_verifier=verifier_untouched,
            )
            stub.assert_no_pending_responses()
        self.assertEqual(tamper_outcome.status, "invalid")
        self.assertEqual(tamper_outcome.reason, "artifact_size_mismatch")

        # 5. KMS provider failure (timeout) raises KmsProviderError, distinct from invalid signature
        def timeout_factory(_: str) -> Any:
            raise ReadTimeoutError(endpoint_url="https://kms.eu-central-1.amazonaws.com")

        timeout_verifier = KmsEvidenceSigner(settings, client_factory=timeout_factory)
        with self.assertRaises(KmsProviderError) as timeout_exc:
            verify_signed_evidence(
                manifest_raw=real_manifest.model_dump_json(),
                signature_raw=detached.model_dump_json(),
                artifacts=ARTIFACTS,
                registry=registry,
                require_real=True,
                real_verifier=timeout_verifier,
            )
        self.assertEqual(timeout_exc.exception.code, "kms_timeout")

        # 6. Oversized manifest (> 4096 bytes) fails closed before any KMS SDK call
        many_artifacts = tuple(
            ArtifactDescriptor(
                id=f"artifact-padding-identifier-number-{i:02d}-for-size-limit",
                kind="cbom",
                media_type="application/vnd.cyclonedx+json",
                size_bytes=128,
                sha256="sha256:" + f"{i:02x}" * 32,
            )
            for i in range(25)
        )
        oversized = real_manifest.model_copy(update={"artifacts": many_artifacts})
        with self.assertRaises(ManifestSizeError):
            KmsEvidenceSigner(settings, client_factory=timeout_factory).sign(
                oversized, registry
            )

        # 7. Mock key cannot be passed to KmsEvidenceSigner
        mock_manifest = parse_manifest(MANIFEST_RAW)
        mock_registry = TrustedKeyRegistry(
            (
                TrustedKey(
                    key_id="mock:local-sim-active-v1",
                    provider="mock",
                    mode="simulated",
                    algorithm="MOCK_HMAC_SHA256",
                    status="active",
                    created_at=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
                ),
            )
        )
        with self.assertRaises(KeyTrustError) as key_exc:
            KmsEvidenceSigner(settings, client_factory=timeout_factory).sign(
                mock_manifest, mock_registry
            )
        self.assertEqual(key_exc.exception.code, "key_provider_mismatch")

    def test_private_encrypted_s3_put_and_get_bundle(self) -> None:
        settings = S3EvidenceSettings(
            region="eu-central-1",
            bucket="qg-evidence-private-dev",
            prefix="evidence/v1",
            sse_kms_key_id=KMS_ARN,
        )
        org_id = UUID("00000000-0000-4000-8000-0000000000a1")
        signed_id = UUID("10000000-0000-4000-8000-000000000b24")
        manifest_bytes = b'{"manifest":true}'
        sig_bytes = b'{"sig":true}'
        art_bytes = b"diff-content"

        def b64hash(data: bytes) -> str:
            return base64.b64encode(sha256(data).digest()).decode("ascii")

        put_client = self._s3_client()
        with Stubber(put_client) as stub:
            for key, body, ctype in (
                (f"evidence/v1/{org_id}/{signed_id}/manifest.v1.json", manifest_bytes, "application/json"),
                (f"evidence/v1/{org_id}/{signed_id}/signature.v1.json", sig_bytes, "application/json"),
                (f"evidence/v1/{org_id}/{signed_id}/artifacts/lab-patch", art_bytes, "text/x-diff"),
            ):
                stub.add_response(
                    "put_object",
                    {"ETag": '"etag"'},
                    {
                        "Bucket": "qg-evidence-private-dev",
                        "Key": key,
                        "Body": body,
                        "ContentType": ctype,
                        "ChecksumSHA256": b64hash(body),
                        "ServerSideEncryption": "aws:kms",
                        "SSEKMSKeyId": KMS_ARN,
                    },
                )
            store = PrivateS3EvidenceStore(settings, client_factory=lambda _: put_client)
            refs = store.put_bundle(
                organization_id=org_id,
                signed_artifact_id=signed_id,
                manifest_bytes=manifest_bytes,
                signature_bytes=sig_bytes,
                artifacts={"lab-patch": ("text/x-diff", art_bytes)},
            )
            stub.assert_no_pending_responses()
        self.assertEqual(refs.bucket, "qg-evidence-private-dev")
        self.assertEqual(
            refs.manifest_key, f"evidence/v1/{org_id}/{signed_id}/manifest.v1.json"
        )

        # Read object back and verify NoSuchKey maps to S3EvidenceError
        get_client = self._s3_client()
        with Stubber(get_client) as stub:
            stub.add_response(
                "get_object",
                {"Body": BytesIO(manifest_bytes)},
                {"Bucket": "qg-evidence-private-dev", "Key": refs.manifest_key},
            )
            read_back = PrivateS3EvidenceStore(
                settings, client_factory=lambda _: get_client
            ).get_object_bytes(refs.manifest_key)
            stub.assert_no_pending_responses()
        self.assertEqual(read_back, manifest_bytes)

        missing_client = self._s3_client()
        with Stubber(missing_client) as stub:
            stub.add_client_error(
                "get_object",
                service_error_code="NoSuchKey",
                service_message="Not found",
                http_status_code=404,
                expected_params={"Bucket": "qg-evidence-private-dev", "Key": refs.manifest_key},
            )
            with self.assertRaises(S3EvidenceError) as err:
                PrivateS3EvidenceStore(
                    settings, client_factory=lambda _: missing_client
                ).get_object_bytes(refs.manifest_key)
            self.assertEqual(err.exception.code, "s3_object_not_found")
