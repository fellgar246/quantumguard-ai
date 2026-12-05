"""Durable submission of tenant-scoped repository scans."""

import json
import re
from dataclasses import dataclass
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, digest, not_found

IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._~-]{1,128}")


@dataclass(frozen=True)
class ScanSubmission:
    scan_id: UUID
    created: bool


def enqueue_scan(
    session: Session,
    principal: Principal,
    *,
    authorization_id: UUID,
    idempotency_key: str,
    correlation_id: UUID,
) -> ScanSubmission:
    """Reserve a key and create its scan in the caller's authorized transaction."""
    if principal.role not in {"admin", "analyst"}:
        raise AccessError(
            403, "role_denied", "This action requires an administrator or analyst."
        )
    if not IDEMPOTENCY_KEY.fullmatch(idempotency_key):
        raise AccessError(422, "validation_error", "The idempotency key is invalid.")

    scan_id = uuid4()
    key = {
        "organization_id": principal.organization_id,
        "key_hash": digest(idempotency_key),
        "request_hash": digest(
            json.dumps(
                {"authorization_id": str(authorization_id)}, separators=(",", ":")
            )
        ),
        "scan_id": scan_id,
    }
    reserved = session.scalar(
        text("""
        INSERT INTO quantumguard.scan_idempotency (organization_id, key_hash, request_hash, scan_id)
        VALUES (:organization_id, :key_hash, :request_hash, :scan_id)
        ON CONFLICT (organization_id, key_hash) DO NOTHING
        RETURNING scan_id
    """),
        key,
    )
    if reserved is None:
        binding = (
            session.execute(
                text("""
            SELECT request_hash, scan_id FROM quantumguard.scan_idempotency
            WHERE organization_id = :organization_id AND key_hash = :key_hash
            FOR UPDATE
        """),
                key,
            )
            .mappings()
            .one()
        )
        previous = (
            session.execute(
                text("""
            SELECT requested_by,
                finished_at IS NULL OR clock_timestamp() < finished_at + interval '24 hours' AS retained
            FROM quantumguard.scan_jobs WHERE organization_id = :organization_id AND id = :scan_id
        """),
                {
                    "organization_id": principal.organization_id,
                    "scan_id": binding["scan_id"],
                },
            )
            .mappings()
            .one()
        )
        if previous["retained"]:
            if (
                binding["request_hash"] != key["request_hash"]
                or previous["requested_by"] != principal.user_id
            ):
                raise AccessError(
                    409,
                    "idempotency_conflict",
                    "The idempotency key is already in use.",
                )
            return ScanSubmission(scan_id=binding["scan_id"], created=False)
        session.execute(
            text("""
            UPDATE quantumguard.scan_idempotency SET request_hash = :request_hash, scan_id = :scan_id
            WHERE organization_id = :organization_id AND key_hash = :key_hash
        """),
            key,
        )

    scope = (
        session.execute(
            text("""
        SELECT application_id, repository_id, snapshot, expires_at, revoked_at
        FROM quantumguard.authorizations
        WHERE organization_id = :organization_id AND id = :authorization_id
        FOR SHARE
    """),
            {
                "organization_id": principal.organization_id,
                "authorization_id": authorization_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    if scope is None:
        raise not_found()
    if scope["repository_id"] is None:
        raise AccessError(
            422, "unsupported_scope", "A repository authorization is required."
        )
    if scope["revoked_at"] is not None or not session.scalar(
        text("""
        SELECT clock_timestamp() < :expires_at
    """),
        {"expires_at": scope["expires_at"]},
    ):
        raise AccessError(
            409, "authorization_inactive", "The authorization is no longer active."
        )

    session.execute(
        text("""
        INSERT INTO quantumguard.scan_jobs (
            organization_id, id, requested_by, correlation_id, authorization_id,
            application_id, repository_id, snapshot, authorization_expires_at
        ) VALUES (
            :organization_id, :scan_id, :requested_by, :correlation_id, :authorization_id,
            :application_id, :repository_id, :snapshot, :expires_at
        )
    """),
        {
            **scope,
            "organization_id": principal.organization_id,
            "scan_id": scan_id,
            "requested_by": principal.user_id,
            "correlation_id": correlation_id,
            "authorization_id": authorization_id,
        },
    )
    session.execute(
        text("""
        INSERT INTO quantumguard.scan_outbox
            (organization_id, event_type, aggregate_id, correlation_id, occurred_at, status)
        VALUES (:organization_id, 'scan.requested', :scan_id, :correlation_id, transaction_timestamp(), 'queued')
    """),
        {
            "organization_id": principal.organization_id,
            "scan_id": scan_id,
            "correlation_id": correlation_id,
        },
    )
    return ScanSubmission(scan_id=scan_id, created=True)
