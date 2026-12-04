"""Application registration and exact, expiring scope grants."""

from base64 import urlsafe_b64decode, urlsafe_b64encode
from collections.abc import Mapping
from datetime import date
from hmac import compare_digest, digest
from ipaddress import ip_address
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request
from pydantic import AwareDatetime, BaseModel, Field, StringConstraints, field_validator
from sqlalchemy import text
from sqlalchemy.engine import RowMapping
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, audit, authorized, not_found
from app.auth import Command
from app.contracts import API_PREFIX, CursorQuery

router = APIRouter(prefix=API_PREFIX, tags=["Asset registry"])
Label = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)
]
Criticality = Literal["low", "medium", "high", "critical"]
Sensitivity = Literal["public", "internal", "confidential", "restricted"]


class Page[Model: BaseModel](BaseModel):
    items: list[Model]
    next_cursor: str | None


class ApplicationInput(Command):
    name: Label
    owner: Label
    environment: Label
    criticality: Criticality
    sensitivity: Sensitivity
    confidentiality_until: date


class ApplicationPatch(Command):
    name: Label | None = None
    owner: Label | None = None
    environment: Label | None = None
    criticality: Criticality | None = None
    sensitivity: Sensitivity | None = None
    confidentiality_until: date | None = None


class Application(ApplicationInput):
    id: UUID


class RepositoryInput(Command):
    name: Label


class Repository(RepositoryInput):
    id: UUID


class EndpointInput(Command):
    host: Annotated[
        str, StringConstraints(strip_whitespace=True, to_lower=True, max_length=253)
    ]
    port: Annotated[int, Field(ge=1, le=65535)]

    @field_validator("host")
    @classmethod
    def exact_host(cls, value: str) -> str:
        if "%" not in value:
            try:
                return str(ip_address(value))
            except ValueError:
                pass
        labels = value.split(".")
        if (
            len(labels) < 2
            or not any(char.isalpha() for char in labels[-1])
            or any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not all(
                    char.isascii() and (char.isalnum() or char == "-") for char in label
                )
                for label in labels
            )
        ):
            raise ValueError("Enter an exact hostname or IP address.")
        return value


class Endpoint(EndpointInput):
    id: UUID


class RepositoryScope(Command):
    kind: Literal["repository"]
    repository_id: UUID
    snapshot: Annotated[
        str, StringConstraints(pattern=r"^(commit:[a-f0-9]{40}|sha256:[a-f0-9]{64})$")
    ]


class EndpointScope(Command):
    kind: Literal["endpoint"]
    endpoint_id: UUID


class AuthorizationInput(Command):
    application_id: UUID
    scope: Annotated[RepositoryScope | EndpointScope, Field(discriminator="kind")]
    expires_at: AwareDatetime


class AuthorizationView(BaseModel):
    id: UUID
    application_id: UUID
    scope: RepositoryScope | EndpointScope
    granted_by: UUID
    granted_at: AwareDatetime
    expires_at: AwareDatetime
    revoked_at: AwareDatetime | None
    status: Literal["active", "revoked", "expired"]


def insert(
    session: Session, statement: str, params: Mapping[str, object]
) -> RowMapping:
    try:
        return session.execute(text(statement), params).mappings().one()
    except IntegrityError as error:
        if getattr(error.orig, "sqlstate", None) == "23505":
            raise AccessError(
                409, "already_registered", "A record with these details already exists."
            ) from None
        raise


def page_position(query: CursorQuery, principal: Principal, key: str) -> UUID:
    if query.cursor is None:
        return UUID(int=0)
    try:
        raw = urlsafe_b64decode(query.cursor.encode() + b"=" * (-len(query.cursor) % 4))
        position = UUID(bytes=raw[:16])
        if len(raw) == 48 and compare_digest(
            raw[16:], cursor_signature(principal, key, position)
        ):
            return position
    except (ValueError, UnicodeError):
        pass
    raise AccessError(
        422, "invalid_cursor", "Use a cursor from this list in the current workspace."
    )


def cursor_signature(principal: Principal, key: str, position: UUID) -> bytes:
    return digest(
        bytes.fromhex(principal.token_digest),
        f"{principal.organization_id}/{key}/{position}".encode(),
        "sha256",
    )


def paged[Model: BaseModel](
    items: list[Model], principal: Principal, query: CursorQuery, key: str
) -> Page[Model]:
    result = items[: query.limit]
    if len(items) <= query.limit:
        return Page(items=result, next_cursor=None)
    position = UUID(str(result[-1].model_dump()["id"]))
    cursor = (
        urlsafe_b64encode(position.bytes + cursor_signature(principal, key, position))
        .decode()
        .rstrip("=")
    )
    return Page(items=result, next_cursor=cursor)


def application_record(
    session: Session, principal: Principal, application_id: UUID, *, lock: bool = False
) -> Application:
    statement = """
        SELECT id, name, owner, environment, criticality, sensitivity, confidentiality_until
        FROM quantumguard.applications WHERE organization_id = :org AND id = :id
    """
    row = (
        session.execute(
            text(statement + (" FOR UPDATE" if lock else "")),
            {
                "org": principal.organization_id,
                "id": application_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise not_found()
    return Application.model_validate(row)


@router.get("/applications")
def applications(
    request: Request, query: Annotated[CursorQuery, Query()]
) -> Page[Application]:
    key = "applications"
    with authorized(request) as (session, principal):
        rows = session.execute(
            text("""
            SELECT id, name, owner, environment, criticality, sensitivity, confidentiality_until
            FROM quantumguard.applications WHERE organization_id = :org AND id > :position
            ORDER BY id LIMIT :limit
        """),
            {
                "org": principal.organization_id,
                "position": page_position(query, principal, key),
                "limit": query.limit + 1,
            },
        ).mappings()
        return paged(
            [Application.model_validate(row) for row in rows], principal, query, key
        )


@router.post("/applications", status_code=201)
def create_application(payload: ApplicationInput, request: Request) -> Application:
    with authorized(request, admin=True) as (session, principal):
        row = insert(
            session,
            """
            INSERT INTO quantumguard.applications
                (organization_id, id, name, owner, environment, criticality, sensitivity, confidentiality_until)
            VALUES (:org, :id, :name, :owner, :environment, :criticality, :sensitivity, :confidentiality_until)
            RETURNING id, name, owner, environment, criticality, sensitivity, confidentiality_until
        """,
            {"org": principal.organization_id, "id": uuid4(), **payload.model_dump()},
        )
        record = Application.model_validate(row)
        audit(session, request, "application.created", resource_id=record.id)
        return record


@router.get("/applications/{application_id}")
def application(application_id: UUID, request: Request) -> Application:
    with authorized(request) as (session, principal):
        return application_record(session, principal, application_id)


@router.patch("/applications/{application_id}")
def update_application(
    application_id: UUID, payload: ApplicationPatch, request: Request
) -> Application:
    with authorized(request) as (session, principal):
        current = application_record(
            session, principal, application_id, lock=principal.role == "admin"
        )
        require_admin(principal)
        changes = payload.model_dump(exclude_unset=True)
        if not changes or None in changes.values():
            raise AccessError(
                422, "invalid_update", "Provide at least one valid field to update."
            )
        row = insert(
            session,
            """
            UPDATE quantumguard.applications SET name = :name, owner = :owner, environment = :environment,
                criticality = :criticality, sensitivity = :sensitivity, confidentiality_until = :confidentiality_until
            WHERE organization_id = :org AND id = :id
            RETURNING id, name, owner, environment, criticality, sensitivity, confidentiality_until
        """,
            {"org": principal.organization_id, **current.model_dump(), **changes},
        )
        audit(session, request, "application.updated", resource_id=current.id)
        return Application.model_validate(row)


def require_admin(principal: Principal) -> None:
    if principal.role != "admin":
        raise AccessError(403, "role_denied", "This action requires an administrator.")


def list_children[Model: BaseModel](
    request: Request,
    query: CursorQuery,
    application_id: UUID,
    name: str,
    statement: str,
    model: type[Model],
) -> Page[Model]:
    key = f"{application_id}/{name}"
    with authorized(request) as (session, principal):
        application_record(session, principal, application_id)
        rows = session.execute(
            text(statement),
            {
                "org": principal.organization_id,
                "app": application_id,
                "position": page_position(query, principal, key),
                "limit": query.limit + 1,
            },
        ).mappings()
        return paged([model.model_validate(row) for row in rows], principal, query, key)


@router.get("/applications/{application_id}/repositories")
def repositories(
    application_id: UUID, request: Request, query: Annotated[CursorQuery, Query()]
) -> Page[Repository]:
    return list_children(
        request,
        query,
        application_id,
        "repositories",
        """
        SELECT id, name FROM quantumguard.repositories
        WHERE organization_id = :org AND application_id = :app AND id > :position ORDER BY id LIMIT :limit
    """,
        Repository,
    )


@router.post("/applications/{application_id}/repositories", status_code=201)
def register_repository(
    application_id: UUID, payload: RepositoryInput, request: Request
) -> Repository:
    with authorized(request) as (session, principal):
        application_record(session, principal, application_id)
        require_admin(principal)
        record = Repository.model_validate(
            insert(
                session,
                """
            INSERT INTO quantumguard.repositories (organization_id, application_id, id, name)
            VALUES (:org, :app, :id, :name) RETURNING id, name
        """,
                {
                    "org": principal.organization_id,
                    "app": application_id,
                    "id": uuid4(),
                    "name": payload.name,
                },
            )
        )
        audit(session, request, "repository.registered", resource_id=record.id)
        return record


@router.get("/applications/{application_id}/endpoints")
def endpoints(
    application_id: UUID, request: Request, query: Annotated[CursorQuery, Query()]
) -> Page[Endpoint]:
    return list_children(
        request,
        query,
        application_id,
        "endpoints",
        """
        SELECT id, host, port FROM quantumguard.endpoints
        WHERE organization_id = :org AND application_id = :app AND id > :position ORDER BY id LIMIT :limit
    """,
        Endpoint,
    )


@router.post("/applications/{application_id}/endpoints", status_code=201)
def register_endpoint(
    application_id: UUID, payload: EndpointInput, request: Request
) -> Endpoint:
    with authorized(request) as (session, principal):
        application_record(session, principal, application_id)
        require_admin(principal)
        record = Endpoint.model_validate(
            insert(
                session,
                """
            INSERT INTO quantumguard.endpoints (organization_id, application_id, id, host, port)
            VALUES (:org, :app, :id, :host, :port) RETURNING id, host, port
        """,
                {
                    "org": principal.organization_id,
                    "app": application_id,
                    "id": uuid4(),
                    **payload.model_dump(),
                },
            )
        )
        audit(session, request, "endpoint.registered", resource_id=record.id)
        return record


def authorization_view(row: RowMapping) -> AuthorizationView:
    scope = (
        {
            "kind": "repository",
            "repository_id": row["repository_id"],
            "snapshot": row["snapshot"],
        }
        if row["repository_id"]
        else {"kind": "endpoint", "endpoint_id": row["endpoint_id"]}
    )
    status = (
        "revoked"
        if row["revoked_at"]
        else "expired"
        if row["expires_at"] <= row["evaluated_at"]
        else "active"
    )
    return AuthorizationView.model_validate({**row, "scope": scope, "status": status})


@router.get("/applications/{application_id}/authorizations")
def authorizations(
    application_id: UUID, request: Request, query: Annotated[CursorQuery, Query()]
) -> Page[AuthorizationView]:
    key = f"{application_id}/authorizations"
    with authorized(request) as (session, principal):
        application_record(session, principal, application_id)
        rows = session.execute(
            text("""
            SELECT *, now() AS evaluated_at FROM quantumguard.authorizations
            WHERE organization_id = :org AND application_id = :app AND id > :position ORDER BY id LIMIT :limit
        """),
            {
                "org": principal.organization_id,
                "app": application_id,
                "position": page_position(query, principal, key),
                "limit": query.limit + 1,
            },
        ).mappings()
        return paged([authorization_view(row) for row in rows], principal, query, key)


@router.post("/authorizations", status_code=201)
def grant_authorization(
    payload: AuthorizationInput, request: Request
) -> AuthorizationView:
    with authorized(request) as (session, principal):
        application_record(session, principal, payload.application_id)
        require_admin(principal)
        org, app = principal.organization_id, payload.application_id
        repository = (
            payload.scope if isinstance(payload.scope, RepositoryScope) else None
        )
        endpoint = payload.scope if isinstance(payload.scope, EndpointScope) else None
        query = (
            "SELECT 1 FROM quantumguard.repositories WHERE organization_id = :org AND application_id = :app AND id = :id"
            if repository
            else "SELECT 1 FROM quantumguard.endpoints WHERE organization_id = :org AND application_id = :app AND id = :id"
        )
        target = (
            payload.scope.repository_id
            if isinstance(payload.scope, RepositoryScope)
            else payload.scope.endpoint_id
        )
        if session.scalar(text(query), {"org": org, "app": app, "id": target}) is None:
            raise not_found()
        row = (
            session.execute(
                text("""
            INSERT INTO quantumguard.authorizations
                (organization_id, application_id, id, repository_id, snapshot, endpoint_id,
                 granted_by, granted_at, expires_at)
            SELECT :org, :app, :id, :repository, :snapshot, :endpoint, :actor, now(), :expires
            WHERE CAST(:expires AS timestamptz) > now()
            RETURNING *, now() AS evaluated_at
        """),
                {
                    "org": org,
                    "app": app,
                    "id": uuid4(),
                    "actor": principal.user_id,
                    "repository": repository.repository_id if repository else None,
                    "snapshot": repository.snapshot if repository else None,
                    "endpoint": endpoint.endpoint_id if endpoint else None,
                    "expires": payload.expires_at,
                },
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            raise AccessError(
                422, "invalid_expiry", "The expiry must be in the future."
            )
        record = authorization_view(row)
        audit(session, request, "authorization.granted", resource_id=record.id)
        return record


@router.post("/authorizations/{authorization_id}/revoke")
def revoke_authorization(authorization_id: UUID, request: Request) -> AuthorizationView:
    with authorized(request) as (session, principal):
        params = {
            "org": principal.organization_id,
            "id": authorization_id,
            "actor": principal.user_id,
        }
        existing = (
            session.execute(
                text("""
            SELECT *, now() AS evaluated_at FROM quantumguard.authorizations
            WHERE organization_id = :org AND id = :id FOR UPDATE
        """),
                params,
            )
            .mappings()
            .one_or_none()
        )
        if existing is None:
            raise not_found()
        require_admin(principal)
        if existing["revoked_at"] is not None:
            return authorization_view(existing)
        row = (
            session.execute(
                text("""
            UPDATE quantumguard.authorizations SET revoked_at = clock_timestamp(), revoked_by = :actor
            WHERE organization_id = :org AND id = :id
            RETURNING *, now() AS evaluated_at
        """),
                params,
            )
            .mappings()
            .one()
        )
        audit(session, request, "authorization.revoked", resource_id=authorization_id)
        return authorization_view(row)
