"""Local login, workspace selection, session inspection and logout."""

from datetime import UTC, datetime
from secrets import token_urlsafe
from threading import BoundedSemaphore
from typing import Annotated
from uuid import UUID

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Request, Response
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
)
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import (
    SESSION_LIFETIME,
    AccessError,
    Principal,
    Role,
    audit,
    authorized,
    context_value,
    digest,
    not_found,
    set_session_cookie,
    trusted_origin,
)
from app.contracts import API_PREFIX
from app.database import Database

router = APIRouter(prefix=f"{API_PREFIX}/auth", tags=["Session"])
hasher = PasswordHasher(memory_cost=19456, time_cost=2, parallelism=1)
dummy_hash = hasher.hash(token_urlsafe(32))
password_slots = BoundedSemaphore(4)
Email = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        max_length=254,
        pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$",
    ),
]


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Command):
    email: Email
    password: Annotated[SecretStr, Field(min_length=1, max_length=256)]


class SwitchWorkspace(Command):
    organization_id: UUID


class Workspace(BaseModel):
    organization_id: UUID
    name: str
    role: Role


class SessionInfo(BaseModel):
    user_id: UUID
    active: Workspace
    workspaces: list[Workspace]
    expires_at: AwareDatetime
    csrf_token: str


def workspaces(session: Session, user_id: UUID) -> list[Workspace]:
    records = session.execute(
        text("""
        SELECT m.organization_id, o.name, m.role
        FROM quantumguard.memberships m
        JOIN quantumguard.organizations o ON o.id = m.organization_id
        WHERE m.user_id = :user_id AND m.active ORDER BY o.name, o.id
    """),
        {"user_id": user_id},
    ).mappings()
    return [Workspace.model_validate(dict(record)) for record in records]


def session_info(session: Session, principal: Principal) -> SessionInfo:
    choices = workspaces(session, principal.user_id)
    active = next(
        (
            entry
            for entry in choices
            if entry.organization_id == principal.organization_id
        ),
        None,
    )
    if active is None:
        raise AccessError(401, "session_required", "Sign in to continue.")
    return SessionInfo(
        user_id=principal.user_id,
        active=active,
        workspaces=choices,
        expires_at=principal.expires_at,
        csrf_token=principal.csrf_token,
    )


def login_allowed(request: Request, email: str) -> bool:
    database: Database = request.app.state.database
    source = request.client.host if request.client else "local"
    with database.transaction() as session:
        session.execute(
            text("""
            DELETE FROM quantumguard.login_rates
            WHERE window_start < clock_timestamp() - interval '10 minutes'
        """)
        )
        for bucket, minutes, limit in (
            (f"source:{source}", 1, 60),
            (f"account:{email}", 5, 8),
        ):
            count = session.scalar(
                text("""
                INSERT INTO quantumguard.login_rates (bucket, window_start, attempts)
                VALUES (:bucket, date_bin(make_interval(mins => :minutes), now(),
                                         timestamptz '2020-01-01 UTC'), 1)
                ON CONFLICT (bucket, window_start) DO UPDATE
                SET attempts = LEAST(10000, quantumguard.login_rates.attempts + 1)
                RETURNING attempts
            """),
                {"bucket": digest(bucket), "minutes": minutes},
            )
            if count is None or count > limit:
                return False
    return True


@router.post("/login")
def login(payload: Login, request: Request, response: Response) -> SessionInfo:
    trusted_origin(request)
    media = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media != "application/json" or request.headers.getlist("x-qg-login") != ["1"]:
        raise AccessError(
            403, "login_request_denied", "The sign-in request could not be verified."
        )
    if not login_allowed(request, payload.email) or not password_slots.acquire(
        blocking=False
    ):
        raise AccessError(429, "login_rate_limited", "Wait before trying again.")

    database: Database = request.app.state.database
    with database.transaction() as session:
        try:
            context_value(session, "email", payload.email)
            record = (
                session.execute(
                    text("""
                SELECT id, password_hash FROM quantumguard.users WHERE email = :email
            """),
                    {"email": payload.email},
                )
                .mappings()
                .one_or_none()
            )
            context_value(session, "email")
            hasher.verify(
                record["password_hash"] if record else dummy_hash,
                payload.password.get_secret_value(),
            )
        except (VerificationError, InvalidHashError):
            raise AccessError(
                401, "login_denied", "The email or password is incorrect."
            ) from None
        finally:
            password_slots.release()

        if record is None:
            raise AccessError(
                401, "login_denied", "The email or password is incorrect."
            )
        context_value(session, "user", record["id"])
        choices = workspaces(session, record["id"])
        if not choices:
            raise AccessError(
                401, "login_denied", "The email or password is incorrect."
            )

        workspace = choices[0]
        token, csrf = token_urlsafe(32), token_urlsafe(32)
        expires = session.scalar(
            text("""
            INSERT INTO quantumguard.sessions
                (token_digest, csrf_token, organization_id, user_id, expires_at, idle_until)
            VALUES (:digest, :csrf, :organization_id, :user_id,
                    now() + interval '8 hours', now() + interval '30 minutes')
            RETURNING expires_at
        """),
            {
                "digest": digest(token),
                "csrf": csrf,
                "organization_id": workspace.organization_id,
                "user_id": record["id"],
            },
        )
        if not isinstance(expires, datetime):
            raise TypeError("Could not create a session expiry.")
        principal = Principal(
            workspace.organization_id,
            record["id"],
            workspace.role,
            digest(token),
            csrf,
            expires,
        )
        request.state.principal = principal
        context_value(session, "organization", workspace.organization_id)
        audit(session, request, "session.login")
        set_session_cookie(request, response, token, SESSION_LIFETIME)
        return SessionInfo(
            user_id=principal.user_id,
            active=workspace,
            workspaces=choices,
            expires_at=principal.expires_at,
            csrf_token=csrf,
        )


@router.get("/me")
def me(request: Request) -> SessionInfo:
    with authorized(request, workspace=False) as (session, principal):
        return session_info(session, principal)


@router.post("/workspace")
def switch_workspace(
    payload: SwitchWorkspace, request: Request, response: Response
) -> SessionInfo:
    with authorized(request) as (session, principal):
        choices = workspaces(session, principal.user_id)
        workspace = next(
            (
                choice
                for choice in choices
                if choice.organization_id == payload.organization_id
            ),
            None,
        )
        if workspace is None:
            raise not_found()
        token, csrf = token_urlsafe(32), token_urlsafe(32)
        session.execute(
            text("""
            UPDATE quantumguard.sessions SET token_digest = :new_digest, csrf_token = :csrf,
                organization_id = :organization_id WHERE token_digest = :old_digest
        """),
            {
                "new_digest": digest(token),
                "csrf": csrf,
                "organization_id": workspace.organization_id,
                "old_digest": principal.token_digest,
            },
        )
        audit(
            session,
            request,
            "session.workspace_changed",
            resource_id=workspace.organization_id,
        )
        set_session_cookie(
            request,
            response,
            token,
            max(0, int((principal.expires_at - datetime.now(UTC)).total_seconds())),
        )
        return SessionInfo(
            user_id=principal.user_id,
            active=workspace,
            workspaces=choices,
            expires_at=principal.expires_at,
            csrf_token=csrf,
        )


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response) -> None:
    with authorized(request) as (session, principal):
        session.execute(
            text("""
            UPDATE quantumguard.sessions SET revoked_at = clock_timestamp() WHERE token_digest = :digest
        """),
            {"digest": principal.token_digest},
        )
        audit(session, request, "session.logout")
        set_session_cookie(request, response, "", 0)
