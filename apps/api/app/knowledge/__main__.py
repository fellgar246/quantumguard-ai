"""Validate a curated knowledge manifest and local snapshots offline."""

import argparse
import json
from pathlib import Path
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from app.database import Database
from app.knowledge.ingest import ingest_snapshot, write_ingestion
from app.knowledge.manifest import ManifestError, SourceManifest, load_manifest
from app.knowledge.retrieval import activate_index, build_index
from app.knowledge.retrieval_contract import retrieval_schema
from app.knowledge.store import (
    DEFAULT_RETENTION_DAYS,
    activate_source,
    deactivate_source,
    purge_expired_sources,
    register_source,
)
from app.settings import Settings


def run_store_command(args: argparse.Namespace) -> None:
    database = Database(Settings.from_env())
    try:
        if args.command == "register":
            result = register_source(
                database,
                load_manifest(args.manifest),
                args.source_id,
                args.version,
                args.snapshot,
                retention_days=args.retention_days,
            )
            action = "Registered" if result["created"] else "Already registered"
            print(
                f"{action} {args.source_id} {args.version} ({result['artifact_sha256']}, {result['chunk_count']} chunks)."
            )
        elif args.command == "activate":
            changed = activate_source(
                database, load_manifest(args.manifest), args.source_id, args.version
            )
            action = "Activated" if changed else "Already active"
            print(f"{action} {args.source_id} {args.version}.")
        elif args.command == "deactivate":
            changed = deactivate_source(database, args.kind, args.source_id)
            action = "Deactivated" if changed else "No active version for"
            print(f"{action} {args.source_id}.")
        elif args.command == "purge":
            purged = purge_expired_sources(database, args.kind, args.source_id)
            print(
                f"Purged {purged['chunks']} chunk texts across {purged['versions']} versions of {args.source_id}."
            )
        elif args.command == "build-index":
            index = build_index(database, args.organization_id)
            print(
                f"Built retrieval index {index.index_id} for corpus {index.corpus_sha256}."
            )
        else:
            changed = activate_index(database, args.organization_id, args.index_id)
            action = "Activated" if changed else "Already active"
            print(f"{action} retrieval index {args.index_id}.")
    finally:
        database.engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("schema", help="Emit the versioned manifest JSON Schema.")
    contract = commands.add_parser(
        "retrieval-schema", help="Emit a retrieval JSON Schema."
    )
    contract.add_argument("kind", choices=("request", "result"))
    validate = commands.add_parser(
        "validate", help="Validate an operator-reviewed manifest."
    )
    validate.add_argument("manifest", type=Path)
    verify = commands.add_parser(
        "verify", help="Match a local snapshot to an exact source version."
    )
    verify.add_argument("manifest", type=Path)
    verify.add_argument("source_id")
    verify.add_argument("version")
    verify.add_argument("snapshot", type=Path)
    ingest = commands.add_parser(
        "ingest", help="Extract chunks from an approved local snapshot."
    )
    ingest.add_argument("manifest", type=Path)
    ingest.add_argument("source_id")
    ingest.add_argument("version")
    ingest.add_argument("snapshot", type=Path)
    ingest.add_argument(
        "--output", type=Path, required=True, help="Private local JSON output."
    )
    register = commands.add_parser(
        "register", help="Verify and persist a local snapshot and its chunks."
    )
    register.add_argument("manifest", type=Path)
    register.add_argument("source_id")
    register.add_argument("version")
    register.add_argument("snapshot", type=Path)
    register.add_argument("--retention-days", type=int, default=DEFAULT_RETENTION_DAYS)
    activate = commands.add_parser(
        "activate", help="Activate one approved retained version."
    )
    activate.add_argument("manifest", type=Path)
    activate.add_argument("source_id")
    activate.add_argument("version")
    deactivate = commands.add_parser(
        "deactivate", help="Retire the current version of one source."
    )
    purge = commands.add_parser(
        "purge", help="Purge expired chunk text for one source."
    )
    for command in (deactivate, purge):
        command.add_argument("kind", choices=("official", "fixture"))
        command.add_argument("source_id")
    build = commands.add_parser(
        "build-index", help="Build an offline retrieval index for a workspace."
    )
    build.add_argument("organization_id", type=UUID)
    publish = commands.add_parser(
        "activate-index", help="Activate a validated retrieval index."
    )
    publish.add_argument("organization_id", type=UUID)
    publish.add_argument("index_id", type=UUID)
    args = parser.parse_args()
    if args.command == "retrieval-schema":
        print(json.dumps(retrieval_schema(args.kind), indent=2, sort_keys=True))
        return
    if args.command == "schema":
        print(
            json.dumps(
                {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    **SourceManifest.model_json_schema(),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return

    try:
        if args.command in {
            "register",
            "activate",
            "deactivate",
            "purge",
            "build-index",
            "activate-index",
        }:
            run_store_command(args)
            return
        manifest = load_manifest(args.manifest)
        if args.command == "validate":
            print(
                f"Validated {manifest.kind} manifest {manifest.version} ({len(manifest.sources)} source versions)."
            )
        elif args.command == "verify":
            source = manifest.verify_snapshot(
                args.source_id, args.version, args.snapshot
            )
            print(f"Verified {source.id} {source.version} ({source.artifact.sha256}).")
        else:
            result = ingest_snapshot(
                manifest, args.source_id, args.version, args.snapshot
            )
            write_ingestion(args.output, result)
            print(
                f"Ingested {args.source_id} {args.version} ({len(result['chunks'])} chunks)."
            )
    except ManifestError as error:
        parser.exit(1, f"Knowledge verification failed. {error}\n")
    except OSError:
        parser.exit(
            1,
            "Knowledge verification failed. A local file could not be read or written.\n",
        )
    except SQLAlchemyError:
        parser.exit(
            1, "Knowledge operation failed. The database rejected the transaction.\n"
        )
    except ValueError:
        parser.exit(
            1, "Knowledge operation failed. The database settings are invalid.\n"
        )


if __name__ == "__main__":
    main()
