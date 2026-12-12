"""Guarded private encrypted S3 storage adapter for signed evidence bundles.

Enforces tenant-prefixed object keys, server-side encryption (SSE-KMS or AES256),
SHA-256 integrity checksums on upload, and never applies public ACLs.
"""

import base64
from collections.abc import Callable, Mapping
from contextlib import closing
from hashlib import sha256
from typing import Protocol
from uuid import UUID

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

from app.evidence.contracts import EvidenceRecord
from app.integrations.kms_s3_config import S3EvidenceSettings


class _ReadableBody(Protocol):
    def read(self) -> bytes: ...


class S3Client(Protocol):
    def put_object(self, **parameters: object) -> Mapping[str, object]: ...

    def get_object(self, **parameters: object) -> Mapping[str, object]: ...

    def close(self) -> None: ...


class S3EvidenceError(RuntimeError):
    """Typed S3 storage failure."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(detail)


class StoredBundleRefs(EvidenceRecord):
    bucket: str
    manifest_key: str
    signature_key: str
    artifact_keys: dict[str, str]


def new_s3_client(region: str) -> S3Client:
    """Create a single-attempt, timeout-bounded S3 client with default AWS endpoints."""
    session = get_session()
    client: S3Client = session.create_client(
        "s3",
        region_name=region,
        config=Config(
            connect_timeout=5,
            read_timeout=15,
            retries={"max_attempts": 1},
            ignore_configured_endpoint_urls=True,
        ),
    )
    return client


def _map_s3_error(error: Exception) -> S3EvidenceError:
    if isinstance(error, (ConnectTimeoutError, ReadTimeoutError)):
        return S3EvidenceError("s3_timeout", "S3 request timed out.")
    if isinstance(error, (NoCredentialsError, PartialCredentialsError)):
        return S3EvidenceError(
            "s3_credentials_unavailable",
            "Scoped temporary AWS credentials for S3 are not available.",
        )
    if isinstance(error, ParamValidationError):
        return S3EvidenceError(
            "s3_invalid_parameters", "S3 request parameters failed SDK validation."
        )
    if isinstance(error, ClientError):
        code = str(error.response.get("Error", {}).get("Code", "Unknown"))
        if code in {"NoSuchKey", "404"}:
            return S3EvidenceError("s3_object_not_found", "Evidence object not found in S3.")
        if code in {"AccessDenied", "403"}:
            return S3EvidenceError("s3_access_denied", "S3 denied the scoped operation.")
        return S3EvidenceError("s3_provider_error", f"S3 returned error code {code}.")
    if isinstance(error, BotoCoreError):
        return S3EvidenceError("s3_provider_error", "S3 transport error.")
    return S3EvidenceError("s3_provider_error", "Unexpected S3 storage error.")


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(sha256(data).digest()).decode("ascii")


class PrivateS3EvidenceStore:
    """Persist and read tenant-scoped signed evidence bundles in private encrypted S3."""

    def __init__(
        self,
        settings: S3EvidenceSettings,
        *,
        client_factory: Callable[[str], S3Client] = new_s3_client,
    ) -> None:
        self._settings = settings
        self._client_factory = client_factory

    def _base_key(self, organization_id: UUID, signed_artifact_id: UUID) -> str:
        return f"{self._settings.prefix}/{organization_id}/{signed_artifact_id}"

    def _put_encrypted(
        self, client: S3Client, key: str, body: bytes, content_type: str
    ) -> None:
        params: dict[str, object] = {
            "Bucket": self._settings.bucket,
            "Key": key,
            "Body": body,
            "ContentType": content_type,
            "ChecksumSHA256": _sha256_b64(body),
            "ServerSideEncryption": (
                "aws:kms" if self._settings.sse_kms_key_id is not None else "AES256"
            ),
        }
        if self._settings.sse_kms_key_id is not None:
            params["SSEKMSKeyId"] = self._settings.sse_kms_key_id
        client.put_object(**params)

    def put_bundle(
        self,
        *,
        organization_id: UUID,
        signed_artifact_id: UUID,
        manifest_bytes: bytes,
        signature_bytes: bytes,
        artifacts: Mapping[str, tuple[str, bytes]],
    ) -> StoredBundleRefs:
        base = self._base_key(organization_id, signed_artifact_id)
        manifest_key = f"{base}/manifest.v1.json"
        signature_key = f"{base}/signature.v1.json"
        artifact_keys: dict[str, str] = {}
        try:
            with closing(self._client_factory(self._settings.region)) as client:
                self._put_encrypted(
                    client, manifest_key, manifest_bytes, "application/json"
                )
                self._put_encrypted(
                    client, signature_key, signature_bytes, "application/json"
                )
                for artifact_id in sorted(artifacts):
                    media_type, payload = artifacts[artifact_id]
                    key = f"{base}/artifacts/{artifact_id}"
                    self._put_encrypted(client, key, payload, media_type)
                    artifact_keys[artifact_id] = key
        except Exception as error:  # noqa: BLE001
            raise _map_s3_error(error) from None
        return StoredBundleRefs(
            bucket=self._settings.bucket,
            manifest_key=manifest_key,
            signature_key=signature_key,
            artifact_keys=artifact_keys,
        )

    def get_object_bytes(self, key: str) -> bytes:
        try:
            with closing(self._client_factory(self._settings.region)) as client:
                response = client.get_object(Bucket=self._settings.bucket, Key=key)
                body = response.get("Body")
                if body is None or not hasattr(body, "read"):
                    raise S3EvidenceError(
                        "s3_invalid_response", "S3 GetObject returned no readable body."
                    )
                readable: _ReadableBody = body
                return readable.read()
        except S3EvidenceError:
            raise
        except Exception as error:  # noqa: BLE001
            raise _map_s3_error(error) from None
