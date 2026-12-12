"""Validate the B01 local profile before starting development services."""

import os
import sys
from collections.abc import Mapping

LOCAL_DEFAULTS = {
    "APP_ENV": "local",
    "AWS_ENABLED": "false",
    "BEDROCK_ENABLED": "false",
    "EMBEDDINGS_PROVIDER": "mock",
    "KMS_ENABLED": "false",
    "S3_ENABLED": "false",
    "SQS_ENABLED": "false",
    "SCANNER_NETWORK_ENABLED": "false",
    "TLS_LAB_ENABLED": "false",
    "GITHUB_WRITE_ENABLED": "false",
    "HUMAN_APPROVAL_REQUIRED": "true",
}


def validate_local_profile(env: Mapping[str, str]) -> None:
    """Reject unavailable profiles and features without logging input values."""
    for key, required in LOCAL_DEFAULTS.items():
        if env.get(key, required) != required:
            raise ValueError(f"B01 local profile requires {key}={required}.")


def validate_runtime_profile(env: Mapping[str, str]) -> None:
    if env.get("APP_ENV") != "cloud-dev":
        validate_local_profile(env)
        return
    for key, required in LOCAL_DEFAULTS.items():
        if key == "APP_ENV":
            continue
        value = env.get(key, required)
        if key in {"AWS_ENABLED", "BEDROCK_ENABLED", "KMS_ENABLED", "S3_ENABLED"}:
            if value not in {"true", "false"}:
                raise ValueError(f"Cloud-dev requires {key} to be true or false.")
        elif value != required:
            raise ValueError(f"Cloud-dev requires {key}={required}.")


def main() -> int:
    try:
        validate_local_profile(os.environ)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
