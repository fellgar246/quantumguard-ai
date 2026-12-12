"""Validate operator-provided configuration for opt-in AWS KMS and private S3."""

import re
from collections.abc import Mapping
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.integrations.bedrock_config import AwsRegion

KmsKeyArn = Annotated[
    str,
    StringConstraints(
        pattern=r"^arn:aws(?:-[a-z]+)*:kms:[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+:[0-9]{12}:key/[a-zA-Z0-9-]{8,128}$"
    ),
]
S3BucketName = Annotated[
    str,
    StringConstraints(pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"),
]
S3Prefix = Annotated[
    str,
    StringConstraints(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$"),
]
_IP_BUCKET = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


class CloudEvidenceConfigRecord(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class KmsSettings(CloudEvidenceConfigRecord):
    """Guarded AWS KMS ML-DSA-65 RAW signing configuration."""

    region: AwsRegion
    key_id: KmsKeyArn
    key_spec: Literal["ML_DSA_65"] = "ML_DSA_65"
    signing_algorithm: Literal["ML_DSA_SHAKE_256"] = "ML_DSA_SHAKE_256"
    message_type: Literal["RAW"] = "RAW"

    @model_validator(mode="after")
    def check_region_matches_arn(self) -> Self:
        arn_region = self.key_id.split(":", 5)[3]
        if arn_region != self.region:
            raise ValueError("KMS key ARN region must match AWS_REGION.")
        return self

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "KmsSettings":
        try:
            return cls(
                region=env["AWS_REGION"],
                key_id=env["KMS_KEY_ID"],
            )
        except (KeyError, ValueError):
            raise ValueError(
                "Set a valid AWS_REGION and matching KMS_KEY_ID ARN for ML-DSA signing."
            ) from None


class S3EvidenceSettings(CloudEvidenceConfigRecord):
    """Guarded private encrypted S3 storage configuration for evidence bundles."""

    region: AwsRegion
    bucket: S3BucketName
    prefix: S3Prefix = "evidence"
    sse_kms_key_id: KmsKeyArn | None = Field(
        default=None,
        description="Optional KMS key ARN for SSE-KMS; falls back to AES256 when omitted.",
    )

    @model_validator(mode="after")
    def check_bucket_and_prefix(self) -> Self:
        if ".." in self.bucket or _IP_BUCKET.match(self.bucket):
            raise ValueError("Invalid S3 bucket name.")
        if ".." in self.prefix or self.prefix.startswith("/") or self.prefix.endswith("/"):
            raise ValueError("Invalid S3 key prefix.")
        if self.sse_kms_key_id is not None:
            arn_region = self.sse_kms_key_id.split(":", 5)[3]
            if arn_region != self.region:
                raise ValueError("S3 SSE-KMS key ARN region must match AWS_REGION.")
        return self

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "S3EvidenceSettings":
        try:
            prefix = env.get("S3_EVIDENCE_PREFIX") or "evidence"
            sse_key = env.get("S3_SSE_KMS_KEY_ID") or None
            return cls(
                region=env["AWS_REGION"],
                bucket=env["S3_EVIDENCE_BUCKET"],
                prefix=prefix,
                sse_kms_key_id=sse_key,
            )
        except (KeyError, ValueError):
            raise ValueError(
                "Set a valid AWS_REGION and S3_EVIDENCE_BUCKET for private S3 evidence."
            ) from None
