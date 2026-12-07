"""Register immutable catalogs and select the active policy in a workspace."""

from uuid import UUID

from sqlalchemy import RowMapping, text
from sqlalchemy.orm import Session

from app.access import AccessError
from app.database import Database
from app.risk.catalog import Catalog, canonical_json


def register_catalog(database: Database, catalog: Catalog) -> str:
    digest = catalog.digest()
    with database.transaction() as session:
        session.execute(
            text("""
            INSERT INTO quantumguard.risk_rule_versions (version, digest, catalog)
            VALUES (:version, :digest, CAST(:catalog AS jsonb)) ON CONFLICT (version) DO NOTHING
        """),
            {
                "version": catalog.version,
                "digest": digest,
                "catalog": catalog.model_dump_json(exclude_none=True),
            },
        )
        existing = (
            session.execute(
                text("""
            SELECT version, digest, catalog FROM quantumguard.risk_rule_versions WHERE version = :version
        """),
                {"version": catalog.version},
            )
            .mappings()
            .one()
        )
        if existing["digest"] != digest:
            raise ValueError(
                "A catalog version cannot be reused for a different policy."
            )
        checked_catalog(existing)
    return digest


def checked_catalog(row: RowMapping) -> Catalog:
    catalog = Catalog.model_validate_json(canonical_json(row["catalog"]))
    if catalog.version != row["version"] or catalog.digest() != row["digest"]:
        raise RuntimeError("Stored risk catalog integrity check failed.")
    return catalog


def active_policy(session: Session, organization: UUID) -> RowMapping:
    row = (
        session.execute(
            text("""
        SELECT activation.id, activation.version, activation.digest, activation.activated_at,
               activation.activated_by, registered.catalog
        FROM quantumguard.risk_catalog_activations AS activation
        JOIN quantumguard.risk_rule_versions AS registered USING (version, digest)
        WHERE activation.organization_id = :org ORDER BY activation.sequence DESC LIMIT 1
    """),
            {"org": organization},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise AccessError(
            409, "risk_catalog_inactive", "This workspace has no active risk catalog."
        )
    return row
