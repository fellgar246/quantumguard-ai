"""Trusted key registry and verification trust rules for signed evidence.

The verifier obtains authorized keys exclusively from an operator-configured
TrustedKeyRegistry, never from untrusted fields inside a manifest or detached
signature. Trusted key records contain no private or secret material.
"""

import json
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Self
from uuid import UUID

from pydantic import Field, TypeAdapter, model_validator

from app.evidence.contracts import (
    EvidenceRecord,
    KeyId,
    SigningAlgorithm,
    SigningMode,
    SigningProvider,
    _check_provider_mode_algorithm,
)
from app.knowledge.manifest import reject_duplicate_keys
from app.scanner_contract import Digest
from app.scans import UtcTime

KeyStatus = Literal["active", "retired", "revoked"]
DEFAULT_LOCAL_MOCK_KEY_ID = "mock:local-sim-v1"


class TrustedKey(EvidenceRecord):
    """Public trust metadata for one authorized signing key.

    Active keys may sign and verify. Retired keys cannot sign new manifests but
    remain trusted to verify historical manifests. Revoked keys fail closed for
    both signing and verification.
    """

    schema_version: Literal["1.0"] = "1.0"
    key_id: KeyId
    provider: SigningProvider
    mode: SigningMode
    algorithm: SigningAlgorithm
    status: KeyStatus
    tenant_id: UUID | None = Field(
        default=None,
        description="Optional organization scope; null means trusted platform-wide.",
    )
    public_key_sha256: Digest | None = Field(
        default=None,
        description="SHA-256 of the real public key material; must be null for mock keys.",
    )
    created_at: UtcTime
    retired_at: UtcTime | None = None
    revoked_at: UtcTime | None = None

    @model_validator(mode="after")
    def check_invariants(self) -> Self:
        _check_provider_mode_algorithm(self.provider, self.mode, self.algorithm)
        if self.mode == "real" and self.public_key_sha256 is None:
            raise ValueError("Real trusted keys must pin public_key_sha256.")
        if self.mode == "simulated" and self.public_key_sha256 is not None:
            raise ValueError("Simulated mock keys must not declare real public_key_sha256.")
        if self.status == "active" and (
            self.retired_at is not None or self.revoked_at is not None
        ):
            raise ValueError("Active keys cannot have retired_at or revoked_at.")
        if self.status == "retired" and (
            self.retired_at is None or self.revoked_at is not None
        ):
            raise ValueError("Retired keys must have retired_at and no revoked_at.")
        if self.status == "revoked" and self.revoked_at is None:
            raise ValueError("Revoked keys must have revoked_at.")
        return self


class KeyTrustError(ValueError):
    """Raised when a key cannot be used for the requested operation."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class TrustedKeyRegistry:
    """Immutable operator-configured registry of authorized signing keys."""

    def __init__(self, keys: Iterable[TrustedKey]) -> None:
        by_id: dict[str, TrustedKey] = {}
        for key in keys:
            if key.key_id in by_id:
                raise ValueError(f"Duplicate trusted key_id: {key.key_id}")
            by_id[key.key_id] = key
        self._keys: dict[str, TrustedKey] = by_id

    def get(self, key_id: str) -> TrustedKey | None:
        return self._keys.get(key_id)

    def keys(self) -> tuple[TrustedKey, ...]:
        return tuple(
            self._keys[key_id] for key_id in sorted(self._keys)
        )

    def resolve_for_signing(self, key_id: str, tenant_id: UUID) -> TrustedKey:
        key = self._keys.get(key_id)
        if key is None:
            raise KeyTrustError("key_unknown", "Signing key is not in the trusted registry.")
        if key.tenant_id is not None and key.tenant_id != tenant_id:
            raise KeyTrustError(
                "key_untrusted_scope",
                "Signing key is not authorized for this organization.",
            )
        if key.status == "revoked":
            raise KeyTrustError("key_revoked", "Signing key has been revoked.")
        if key.status != "active":
            raise KeyTrustError(
                "key_not_active",
                f"Signing key status '{key.status}' is not permitted for new signatures.",
            )
        return key

    def resolve_for_verification(self, key_id: str, tenant_id: UUID) -> TrustedKey:
        key = self._keys.get(key_id)
        if key is None:
            raise KeyTrustError("key_unknown", "Key is not in the trusted registry.")
        if key.tenant_id is not None and key.tenant_id != tenant_id:
            raise KeyTrustError(
                "key_untrusted_scope",
                "Key is not authorized for this organization.",
            )
        if key.status == "revoked":
            raise KeyTrustError("key_revoked", "Key has been revoked.")
        return key


def parse_trusted_keys(raw: bytes | str) -> TrustedKeyRegistry:
    """Validate a JSON array of trusted keys and reject duplicate JSON keys."""
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    keys = TypeAdapter(tuple[TrustedKey, ...]).validate_json(raw)
    return TrustedKeyRegistry(keys)


def load_trusted_keys(path: Path) -> TrustedKeyRegistry:
    return parse_trusted_keys(path.read_bytes())


def default_trusted_key_registry() -> TrustedKeyRegistry:
    """Return the default offline registry containing one active simulated key."""
    return TrustedKeyRegistry(
        (
            TrustedKey(
                key_id=DEFAULT_LOCAL_MOCK_KEY_ID,
                provider="mock",
                mode="simulated",
                algorithm="MOCK_HMAC_SHA256",
                status="active",
                created_at=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
            ),
        )
    )


def trusted_key_schema() -> dict[str, object]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **TrustedKey.model_json_schema(),
    }
