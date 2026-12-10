"""Emit B20 schemas and install operator-reviewed compatibility matrices."""

import argparse
import json
from pathlib import Path
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from app.agents.compatibility import (
    install_compatibility_matrix,
    load_compatibility_matrix,
)
from app.agents.contracts import agent_schema
from app.database import Database
from app.settings import Settings


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="kind", required=True)
    for kind in ("state", "tool-call", "tool-result"):
        commands.add_parser(kind, help="Emit the versioned JSON Schema.")
    install = commands.add_parser(
        "install-compatibility", help="Activate a reviewed local matrix."
    )
    install.add_argument("organization_id", type=UUID)
    install.add_argument("matrix", type=Path)
    args = parser.parse_args()
    if args.kind == "install-compatibility":
        try:
            matrix = load_compatibility_matrix(args.matrix)
            database = Database(Settings.from_env())
            try:
                changed = install_compatibility_matrix(
                    database, args.organization_id, matrix
                )
            finally:
                database.engine.dispose()
        except (OSError, ValueError, SQLAlchemyError):
            parser.exit(1, "The compatibility matrix could not be installed.\n")
        print(
            f"{'Activated' if changed else 'Already active'} matrix {matrix.version}."
        )
        return
    print(json.dumps(agent_schema(args.kind), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
