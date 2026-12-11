"""Server-side session checks and audit boundaries for protected requests."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from hmac import compare_digest
from typing import Literal
from uuid import UUID, uuid4

from fastapi import Request
from fastapi.responses import Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import Database
from app.settings import Settings

Role = Literal["admin", "analyst", "viewer"]
SESSION_LIFETIME = 8 * 60 * 60


class AccessError(Exception):
    def __init__(
        self, status: int, code: str, detail: str, resource_id: UUID | None = None
    ) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.detail = detail
        # Set only for a resource already verified within the caller's organization.
        self.resource_id = resource_id


@dataclass(frozen=True)
class Principal:
    organization_id: UUID
    user_id: UUID
    role: Role
    token_digest: str
    csrf_token: str
    expires_at: datetime


def digest(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def context_value(session: Session, key: str, value: object = "") -> None:
    session.execute(
        text("SELECT set_config(:key, :value, true)"),
        {
            "key": f"qg.{key}",
            "value": str(value),
        },
    )


def audit(
    session: Session,
    request: Request,
    event: str,
    outcome: str = "success",
    resource_id: UUID | None = None,
) -> None:
    principal: Principal | None = getattr(request.state, "principal", None)
    record_audit(
        session,
        organization_id=principal.organization_id if principal else None,
        actor_id=principal.user_id if principal else None,
        correlation_id=UUID(request.state.correlation_id),
        event=event,
        outcome=outcome,
        resource_id=resource_id,
        occurred_at=datetime.now(UTC),
    )


def record_audit(
    session: Session,
    *,
    organization_id: UUID | None,
    actor_id: UUID | None,
    correlation_id: UUID,
    event: str,
    occurred_at: datetime,
    outcome: str = "success",
    resource_id: UUID | None = None,
) -> None:
    fields = {
        "id": uuid4(),
        "organization_id": organization_id,
        "actor_id": actor_id,
        "correlation_id": correlation_id,
        "event_type": event,
        "outcome": outcome,
        "resource_id": resource_id,
        "occurred_at": occurred_at,
    }
    session.execute(
        text("""
        INSERT INTO quantumguard.audit_events
            (id, organization_id, actor_id, correlation_id, event_type, outcome,
             resource_id, occurred_at, event_hash)
        VALUES (:id, :organization_id, :actor_id, :correlation_id, :event_type,
                :outcome, :resource_id, :occurred_at, :event_hash)
    """),
        {
            **fields,
            "event_hash": digest(json.dumps(fields, sort_keys=True, default=str)),
        },
    )


def audit_denial(request: Request, error: AccessError) -> None:
    database: Database = request.app.state.database
    principal: Principal | None = getattr(request.state, "principal", None)
    with database.transaction() as session:
        if principal:
            context_value(session, "organization", principal.organization_id)
        audit(session, request, error.code, "denied", error.resource_id)


def trusted_origin(request: Request) -> None:
    settings: Settings = request.app.state.settings
    if request.headers.getlist("origin") != [settings.browser_origin]:
        raise AccessError(403, "origin_denied", "The request origin is not allowed.")


def cookie_name(settings: Settings) -> str:
    return (
        "__Host-qg_session"
        if settings.browser_origin.startswith("https:")
        else "qg_session_local"
    )


def set_session_cookie(
    request: Request, response: Response, token: str, max_age: int
) -> None:
    settings: Settings = request.app.state.settings
    response.set_cookie(
        cookie_name(settings),
        token,
        path="/",
        max_age=max_age,
        httponly=True,
        secure=settings.browser_origin.startswith("https:"),
        samesite="strict",
    )


def not_found() -> AccessError:
    return AccessError(404, "not_found", "The requested resource was not found.")


@contextmanager
def authorized(
    request: Request,
    *,
    workspace: bool = True,
    admin: bool = False,
) -> Iterator[tuple[Session, Principal]]:
    database: Database = request.app.state.database
    settings: Settings = request.app.state.settings
    token = request.cookies.get(cookie_name(settings), "")
    if len(token) != 43 or not token.isascii():
        raise AccessError(401, "session_required", "Sign in to continue.")

    with database.transaction() as session:
        token_digest = digest(token)
        context_value(session, "token", token_digest)
        record = (
            session.execute(
                text("""
            SELECT organization_id, user_id, csrf_token, expires_at
            FROM quantumguard.sessions
            WHERE token_digest = :digest AND revoked_at IS NULL
                AND expires_at > clock_timestamp() AND idle_until > clock_timestamp()
            FOR UPDATE
        """),
                {"digest": token_digest},
            )
            .mappings()
            .one_or_none()
        )
        if record is None:
            raise AccessError(401, "session_required", "Sign in to continue.")

        context_value(session, "user", record["user_id"])
        role = session.scalar(
            text("""
            SELECT role FROM quantumguard.memberships
            WHERE organization_id = :organization_id AND user_id = :user_id AND active
        """),
            dict(record),
        )
        if role not in ("admin", "analyst", "viewer"):
            raise AccessError(401, "session_required", "Sign in to continue.")

        principal = Principal(
            record["organization_id"],
            record["user_id"],
            role,
            token_digest,
            record["csrf_token"],
            record["expires_at"],
        )
        request.state.principal = principal
        context_value(session, "organization", principal.organization_id)

        if workspace and request.headers.getlist("x-qg-workspace") != [
            str(principal.organization_id)
        ]:
            raise AccessError(
                409, "workspace_changed", "Refresh the active workspace and try again."
            )
        if request.method not in {"GET", "HEAD"}:
            trusted_origin(request)
            csrf = request.headers.getlist("x-qg-csrf")
            if len(csrf) != 1 or not compare_digest(
                csrf[0].encode(), principal.csrf_token.encode()
            ):
                raise AccessError(
                    403, "csrf_denied", "The request could not be verified."
                )
        if admin and principal.role != "admin":
            raise AccessError(
                403, "role_denied", "This action requires an administrator."
            )

        session.execute(
            text("""
            UPDATE quantumguard.sessions
            SET idle_until = LEAST(expires_at, clock_timestamp() + interval '30 minutes')
            WHERE token_digest = :digest
        """),
            {"digest": principal.token_digest},
        )
        yield session, principal
