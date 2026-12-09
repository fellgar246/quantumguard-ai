"""Emit provider schemas and configure local quota policies."""

import argparse
import json
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from app.database import Database
from app.integrations.provider_contract import provider_schema
from app.integrations.quota import QuotaLimits, configure_quota
from app.settings import Settings


def _quota_scope(value: str) -> UUID | None:
    if value == "global":
        return None
    try:
        return UUID(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Specify global or a workspace UUID."
        ) from None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("request", help="Emit the structured request schema.")
    commands.add_parser("outcome", help="Emit the structured outcome schema.")
    policy = commands.add_parser(
        "quota", help="Set provider limits for a workspace or the global policy."
    )
    policy.add_argument("scope", type=_quota_scope)
    policy.add_argument("--daily-calls", type=int, required=True)
    policy.add_argument("--daily-tokens", type=int, required=True)
    policy.add_argument("--monthly-microusd", type=int, required=True)
    args = parser.parse_args()
    if args.command != "quota":
        print(json.dumps(provider_schema(args.command), indent=2, sort_keys=True))
        return
    try:
        limits = QuotaLimits(
            daily_calls=args.daily_calls,
            daily_tokens=args.daily_tokens,
            monthly_cost_microusd=args.monthly_microusd,
        )
        database = Database(Settings.from_env())
        try:
            configure_quota(database, args.scope, limits)
        finally:
            database.engine.dispose()
    except (ValueError, SQLAlchemyError):
        parser.exit(
            1,
            "Could not set the provider quota. Check the scope, limits and database access.\n",
        )
    print("Set the provider quota policy.")


if __name__ == "__main__":
    main()
