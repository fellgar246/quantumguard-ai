"""Emit the versioned approval binding schema."""

import argparse
import json

from app.approvals.contracts import binding_schema


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("schema",))
    parser.parse_args()
    print(json.dumps(binding_schema(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
