"""Install reviewed matrices and resolve exact, cited compatibility decisions."""

import json
from pathlib import Path
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.agents.contracts import (
    AgentRecord,
    CompatibilityCall,
    CompatibilityEvidence,
    LibraryVersion,
)
from app.database import Database
from app.knowledge.embeddings import MOCK_PROFILE
from app.knowledge.manifest import ManifestError, ManifestVersion, reject_duplicate_keys
from app.knowledge.retrieval import RANKING_VERSION
from app.risk.catalog import Purpose
from app.scanner_contract import AlgorithmID, Digest, LibraryID

MAX_MATRIX_BYTES = 256 * 1024


class CompatibilityEntry(AgentRecord):
    library_id: LibraryID
    library_version: LibraryVersion
    algorithm_id: AlgorithmID
    purpose: Purpose
    disposition: Literal["supported", "unsupported"]
    citation_id: Digest


class CompatibilityMatrix(AgentRecord):
    schema_version: Literal["1.0"] = "1.0"
    version: ManifestVersion
    entries: Annotated[
        tuple[CompatibilityEntry, ...], Field(min_length=1, max_length=512)
    ]

    @model_validator(mode="after")
    def unique_entries(self) -> Self:
        keys = {
            (row.library_id, row.library_version, row.algorithm_id, row.purpose)
            for row in self.entries
        }
        if len(keys) != len(self.entries):
            raise ValueError(
                "Each exact library, version, algorithm and purpose can appear once."
            )
        return self


def load_compatibility_matrix(path: Path) -> CompatibilityMatrix:
    with path.open("rb") as file:
        raw = file.read(MAX_MATRIX_BYTES + 1)
    if len(raw) > MAX_MATRIX_BYTES:
        raise ManifestError("The compatibility matrix exceeds the size limit.")
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    return CompatibilityMatrix.model_validate_json(raw)


def install_compatibility_matrix(
    database: Database, organization_id: UUID, matrix: CompatibilityMatrix
) -> bool:
    """Register an immutable revision and set the workspace's active pointer."""
    matrix = CompatibilityMatrix.model_validate_json(matrix.model_dump_json())
    params = {
        "org": organization_id,
        "version": matrix.version,
        "document": matrix.model_dump_json(),
    }
    with database.transaction() as session:
        organization = session.scalar(
            text(
                "SELECT id FROM quantumguard.organizations WHERE id = :org FOR NO KEY UPDATE"
            ),
            params,
        )
        if organization is None:
            raise ManifestError("The workspace does not exist.")
        session.execute(
            text("""
                INSERT INTO quantumguard.library_compatibility_matrices (organization_id, version, document)
                VALUES (:org, :version, CAST(:document AS jsonb))
                ON CONFLICT (organization_id, version) DO NOTHING
            """),
            params,
        )
        matches = session.scalar(
            text("""
                SELECT document = CAST(:document AS jsonb)
                FROM quantumguard.library_compatibility_matrices
                WHERE organization_id = :org AND version = :version
            """),
            params,
        )
        if not matches:
            raise ManifestError(
                "This workspace already has a different matrix with that version."
            )
        changed = session.scalar(
            text("""
                INSERT INTO quantumguard.library_compatibility_active AS active (organization_id, version)
                VALUES (:org, :version)
                ON CONFLICT (organization_id) DO UPDATE SET version = EXCLUDED.version
                WHERE active.version <> EXCLUDED.version
                RETURNING version
            """),
            params,
        )
        return changed is not None


def read_compatibility(
    session: Session, call: CompatibilityCall
) -> CompatibilityEvidence | None:
    evidence = session.scalar(
        text("""
            SELECT quantumguard.read_library_compatibility(
                :library_id, :library_version, :algorithm_id, :purpose, CAST(:profile AS jsonb), :ranking
            )
        """),
        call.model_dump(exclude={"name"})
        | {"profile": MOCK_PROFILE.model_dump_json(), "ranking": RANKING_VERSION},
    )
    if evidence is None:
        return None
    return CompatibilityEvidence.model_validate(call.model_dump() | evidence)
