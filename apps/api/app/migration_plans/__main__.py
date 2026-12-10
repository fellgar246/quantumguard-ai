"""Emit the versioned migration plan revision schema."""

import argparse
import json

from app.migration_plans.contracts import plan_revision_schema


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("schema",))
    parser.parse_args()
    print(json.dumps(plan_revision_schema(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
