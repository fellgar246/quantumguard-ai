"""Emit the catalog contract or validate a local policy file."""

import argparse
import json
from pathlib import Path

from app.risk.catalog import Catalog, load_catalog


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("schema")
    validate = commands.add_parser("validate")
    validate.add_argument("path", type=Path)
    args = parser.parse_args()
    if args.command == "schema":
        print(
            json.dumps(
                {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    **Catalog.model_json_schema(),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return
    try:
        catalog = load_catalog(args.path)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Risk catalog rejected: {error}\n")
    print(
        f"Risk catalog {catalog.version} validated ({len(catalog.rules)} rules, {catalog.digest()})."
    )


if __name__ == "__main__":
    main()
