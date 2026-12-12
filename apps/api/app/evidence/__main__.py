"""Emit the versioned signed evidence JSON Schemas."""

import argparse
import json

from app.evidence.contracts import manifest_schema, signature_schema
from app.evidence.trust import trusted_key_schema


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=("manifest-schema", "signature-schema", "trusted-key-schema")
    )
    args = parser.parse_args()
    schemas = {
        "manifest-schema": manifest_schema,
        "signature-schema": signature_schema,
        "trusted-key-schema": trusted_key_schema,
    }
    print(json.dumps(schemas[args.command](), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
