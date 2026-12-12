"""Guarded AWS KMS ML-DSA-65 RAW signing and verification adapter.

Least-privilege permissions required:
- ``kms:GetPublicKey`` (preflight capability & public-key digest pinning)
- ``kms:Sign`` (RAW message <= 4,096 UTF-8 bytes, ML_DSA_SHAKE_256)
- ``kms:Verify`` (RAW message <= 4,096 UTF-8 bytes, ML_DSA_SHAKE_256)

No key administration permissions are used, no ordinary DIGEST substitution is
performed, and oversized manifests fail closed before any SDK call.
"""

import base64
from collections.abc import Callable, Mapping
from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256
from typing import Literal, Protocol

from botocore.config import Config  # type: ignore[import-untyped]
from botocore.exceptions import (  # type: ignore[import-untyped]
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    NoCredentialsError,
    ParamValidationError,
    PartialCredentialsError,
    ReadTimeoutError,
)
from botocore.session import get_session  # type: ignore[import-untyped]

from app.evidence.contracts import (
    MAX_MANIFEST_BYTES,
    DetachedSignature,
    EvidenceManifest,
    EvidenceRecord,
    ManifestSizeError,
    canonical_manifest_bytes,
)
from app.evidence.trust import KeyTrustError, TrustedKey, TrustedKeyRegistry
from app.integrations.kms_s3_config import KmsSettings
from app.scanner_contract import Digest

KMS_KEY_SPEC: Literal["ML_DSA_65"] = "ML_DSA_65"
KMS_SIGNING_ALGORITHM: Literal["ML_DSA_SHAKE_256"] = "ML_DSA_SHAKE_256"
KMS_MESSAGE_TYPE: Literal["RAW"] = "RAW"
KMS_KEY_USAGE: Literal["SIGN_VERIFY"] = "SIGN_VERIFY"


class KmsClient(Protocol):
    def get_public_key(self, **parameters: object) -> Mapping[str, object]: ...

    def sign(self, **parameters: object) -> Mapping[str, object]: ...

    def verify(self, **parameters: object) -> Mapping[str, object]: ...

    def close(self) -> None: ...


class KmsProviderError(RuntimeError):
    """Typed provider failure kept separate from cryptographic invalid signatures."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(detail)


class KmsKeyPreflight(EvidenceRecord):
    key_id: str
    key_spec: Literal["ML_DSA_65"]
    key_usage: Literal["SIGN_VERIFY"]
    signing_algorithm: Literal["ML_DSA_SHAKE_256"]
    public_key_sha256: Digest


def new_kms_client(region: str) -> KmsClient:
    """Create a single-attempt, timeout-bounded KMS client with default AWS endpoints."""
    session = get_session()
    client: KmsClient = session.create_client(
        "kms",
        region_name=region,
        config=Config(
            connect_timeout=5,
            read_timeout=10,
            retries={"max_attempts": 1},
            ignore_configured_endpoint_urls=True,
        ),
    )
    return client


def _map_kms_error(error: Exception) -> KmsProviderError:
    if isinstance(error, (ConnectTimeoutError, ReadTimeoutError)):
        return KmsProviderError("kms_timeout", "AWS KMS request timed out.")
    if isinstance(error, (NoCredentialsError, PartialCredentialsError)):
        return KmsProviderError(
            "kms_credentials_unavailable",
            "Scoped temporary AWS credentials for KMS are not available.",
        )
    if isinstance(error, ParamValidationError):
        return KmsProviderError(
            "kms_invalid_parameters", "KMS request parameters failed SDK validation."
        )
    if isinstance(error, ClientError):
        code = str(error.response.get("Error", {}).get("Code", "Unknown"))
        if code in {"AccessDeniedException", "UnauthorizedException"}:
            return KmsProviderError(
                "kms_access_denied", "AWS KMS denied the scoped operation."
            )
        if code in {"ThrottlingException", "LimitExceededException"}:
            return KmsProviderError(
                "kms_throttled", "AWS KMS throttled the request."
            )
        if code in {"DisabledException", "KMSInvalidStateException", "NotFoundException"}:
            return KmsProviderError(
                "kms_key_unavailable", "Configured AWS KMS key is unavailable or disabled."
            )
        return KmsProviderError(
            "kms_provider_error", f"AWS KMS returned error code {code}."
        )
    if isinstance(error, BotoCoreError):
        return KmsProviderError("kms_provider_error", "AWS KMS transport error.")
    return KmsProviderError("kms_provider_error", "Unexpected AWS KMS error.")


def preflight_kms_key(
    settings: KmsSettings,
    *,
    client_factory: Callable[[str], KmsClient] = new_kms_client,
) -> KmsKeyPreflight:
    """Verify via kms:GetPublicKey that the key supports ML_DSA_65 SIGN_VERIFY RAW."""
    try:
        with closing(client_factory(settings.region)) as client:
            response = client.get_public_key(KeyId=settings.key_id)
    except Exception as error:  # noqa: BLE001
        raise _map_kms_error(error) from None

    key_spec = response.get("KeySpec")
    key_usage = response.get("KeyUsage")
    algorithms = response.get("SigningAlgorithms")
    public_key = response.get("PublicKey")

    if key_spec != KMS_KEY_SPEC:
        raise KmsProviderError(
            "kms_unsupported_key_spec",
            f"Expected KMS KeySpec {KMS_KEY_SPEC}, got {key_spec!r}.",
        )
    if key_usage != KMS_KEY_USAGE:
        raise KmsProviderError(
            "kms_unsupported_key_usage",
            f"Expected KMS KeyUsage {KMS_KEY_USAGE}, got {key_usage!r}.",
        )
    if not isinstance(algorithms, list) or KMS_SIGNING_ALGORITHM not in algorithms:
        raise KmsProviderError(
            "kms_unsupported_algorithm",
            f"KMS key does not advertise {KMS_SIGNING_ALGORITHM}.",
        )
    if not isinstance(public_key, (bytes, bytearray)) or not public_key:
        raise KmsProviderError(
            "kms_invalid_public_key", "KMS GetPublicKey returned empty public key bytes."
        )
    return KmsKeyPreflight(
        key_id=settings.key_id,
        key_spec=KMS_KEY_SPEC,
        key_usage=KMS_KEY_USAGE,
        signing_algorithm=KMS_SIGNING_ALGORITHM,
        public_key_sha256="sha256:" + sha256(bytes(public_key)).hexdigest(),
    )


class KmsEvidenceSigner:
    """Opt-in AWS KMS ML-DSA-65 RAW signer and SignatureVerifier."""

    def __init__(
        self,
        settings: KmsSettings,
        *,
        client_factory: Callable[[str], KmsClient] = new_kms_client,
    ) -> None:
        self._settings = settings
        self._client_factory = client_factory

    def sign(
        self,
        manifest: EvidenceManifest,
        registry: TrustedKeyRegistry,
        *,
        signed_at: datetime | None = None,
    ) -> DetachedSignature:
        key = registry.resolve_for_signing(manifest.signer.key_id, manifest.tenant_id)
        if key.provider != "aws_kms" or key.mode != "real" or key.algorithm != "ML_DSA_65":
            raise KeyTrustError(
                "key_provider_mismatch",
                "KmsEvidenceSigner can only sign with trusted aws_kms ML_DSA_65 keys.",
            )
        if key.key_id != self._settings.key_id:
            raise KeyTrustError(
                "key_untrusted_scope",
                "Manifest key_id does not match the configured KMS_KEY_ID.",
            )
        if (
            manifest.signer.provider != key.provider
            or manifest.signer.mode != key.mode
            or manifest.signer.algorithm != key.algorithm
        ):
            raise KeyTrustError(
                "signer_binding_mismatch",
                "Manifest signer fields do not match the trusted KMS key.",
            )
        canonical_bytes = canonical_manifest_bytes(manifest)
        try:
            with closing(self._client_factory(self._settings.region)) as client:
                response = client.sign(
                    KeyId=self._settings.key_id,
                    Message=canonical_bytes,
                    MessageType=KMS_MESSAGE_TYPE,
                    SigningAlgorithm=KMS_SIGNING_ALGORITHM,
                )
        except Exception as error:  # noqa: BLE001
            raise _map_kms_error(error) from None

        returned_alg = response.get("SigningAlgorithm")
        signature = response.get("Signature")
        if returned_alg != KMS_SIGNING_ALGORITHM or not isinstance(
            signature, (bytes, bytearray)
        ) or not signature:
            raise KmsProviderError(
                "kms_invalid_signature_response",
                "AWS KMS Sign response did not return a valid ML_DSA_SHAKE_256 signature.",
            )
        timestamp = (
            datetime.now(UTC) if signed_at is None else signed_at.astimezone(UTC)
        )
        return DetachedSignature(
            manifest_id=manifest.manifest_id,
            manifest_sha256="sha256:" + sha256(canonical_bytes).hexdigest(),
            manifest_bytes_length=len(canonical_bytes),
            key_id=key.key_id,
            provider="aws_kms",
            mode="real",
            algorithm="ML_DSA_65",
            signed_at=timestamp,
            signature_b64=base64.b64encode(bytes(signature)).decode("ascii"),
        )

    def verify_bytes(
        self, key: TrustedKey, canonical_bytes: bytes, signature_bytes: bytes
    ) -> bool:
        if key.provider != "aws_kms" or key.mode != "real" or key.algorithm != "ML_DSA_65":
            return False
        if len(canonical_bytes) > MAX_MANIFEST_BYTES:
            raise ManifestSizeError(len(canonical_bytes), MAX_MANIFEST_BYTES)
        try:
            with closing(self._client_factory(self._settings.region)) as client:
                response = client.verify(
                    KeyId=key.key_id,
                    Message=canonical_bytes,
                    MessageType=KMS_MESSAGE_TYPE,
                    Signature=signature_bytes,
                    SigningAlgorithm=KMS_SIGNING_ALGORITHM,
                )
        except ClientError as error:
            code = str(error.response.get("Error", {}).get("Code", ""))
            if code == "KMSInvalidSignatureException":
                return False
            raise _map_kms_error(error) from None
        except Exception as error:  # noqa: BLE001
            raise _map_kms_error(error) from None

        return (
            response.get("SignatureValid") is True
            and response.get("SigningAlgorithm") == KMS_SIGNING_ALGORITHM
        )
