"""Validate local settings without exposing submitted values."""

import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
)
from sqlalchemy import URL

from app.integrations.bedrock_config import BedrockSettings
from app.integrations.kms_s3_config import KmsSettings, S3EvidenceSettings
from app.local_profile import validate_runtime_profile

DbIdentifier = Annotated[str, Field(pattern=r"^[a-zA-Z_][a-zA-Z0-9_]{0,62}$")]


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    db_host: Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")]
    db_port: Annotated[int, Field(ge=1, le=65535)]
    db_user: DbIdentifier
    db_name: DbIdentifier
    db_password: Annotated[SecretStr, Field(min_length=1)]
    browser_origin: str = "http://127.0.0.1:53000"
    aws_enabled: bool = False
    bedrock_enabled: bool = False
    bedrock: BedrockSettings | None = None
    kms_enabled: bool = False
    kms: KmsSettings | None = None
    s3_enabled: bool = False
    s3_evidence: S3EvidenceSettings | None = None
    migration_plan_policy_file: Path | None = None
    remediation_lab_root: Path | None = None
    evidence_trusted_keys_file: Path | None = None

    @field_validator("browser_origin")
    @classmethod
    def valid_browser_origin(cls, value: str) -> str:
        url = urlsplit(value)
        if (
            not url.hostname or not url.netloc or url.username is not None
            or url.path or url.query or url.fragment or value != f"{url.scheme}://{url.netloc}"
            or (url.scheme != "https" and not (
                url.scheme == "http" and url.hostname in {"127.0.0.1", "localhost", "::1"}
            ))
        ):
            raise ValueError("Expected an HTTPS or HTTP loopback origin.")
        return value

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        values = os.environ if env is None else env
        validate_runtime_profile(values)
        aws_enabled = values.get("AWS_ENABLED") == "true"
        bedrock_enabled = values.get("BEDROCK_ENABLED") == "true"
        bedrock = BedrockSettings.from_env(values) if aws_enabled and bedrock_enabled else None
        kms_enabled = values.get("KMS_ENABLED") == "true"
        kms = KmsSettings.from_env(values) if aws_enabled and kms_enabled else None
        s3_enabled = values.get("S3_ENABLED") == "true"
        s3_evidence = (
            S3EvidenceSettings.from_env(values) if aws_enabled and s3_enabled else None
        )
        try:
            return cls.model_validate(
                {
                    "db_host": values.get("QG_DB_HOST", "db"),
                    "db_port": values.get("QG_DB_INTERNAL_PORT", "5432"),
                    "db_user": values.get("QG_DB_USER", "quantumguard"),
                    "db_name": values.get("QG_DB_NAME", "quantumguard"),
                    "db_password": values.get(
                        "QG_DB_PASSWORD", "quantumguard-local-only"
                    ),
                    "browser_origin": values.get("QG_BROWSER_ORIGIN", "http://127.0.0.1:53000"),
                    "aws_enabled": aws_enabled,
                    "bedrock_enabled": bedrock_enabled,
                    "bedrock": bedrock,
                    "kms_enabled": kms_enabled,
                    "kms": kms,
                    "s3_enabled": s3_enabled,
                    "s3_evidence": s3_evidence,
                    "migration_plan_policy_file": values.get("QG_MIGRATION_PLAN_POLICY_FILE") or None,
                    "remediation_lab_root": values.get("QG_REMEDIATION_LAB_ROOT") or None,
                    "evidence_trusted_keys_file": values.get("QG_EVIDENCE_TRUSTED_KEYS_FILE") or None,
                }
            )
        except ValidationError as error:
            fields = (
                str(item["loc"][0]).upper()
                for item in error.errors(include_input=False)
            )
            variables = ", ".join(
                f"QG_{'DB_INTERNAL_PORT' if field == 'DB_PORT' else field}"
                for field in fields
            )
            raise ValueError(f"Invalid database settings: {variables}.") from None

    def database_url(self) -> URL:
        return URL.create(
            "postgresql+psycopg",
            username=self.db_user,
            password=self.db_password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )


if __name__ == "__main__":
    try:
        Settings.from_env()
    except ValueError as error:
        print(error, file=sys.stderr)
        raise SystemExit(2) from None
