"""Manage roles and active memberships inside one organization."""

from uuid import UUID

from fastapi import APIRouter, Request
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import AccessError, Role, audit, authorized, context_value, not_found
from app.auth import Command, Email
from app.contracts import API_PREFIX

router = APIRouter(prefix=f"{API_PREFIX}/memberships", tags=["Membership"])
FIRST_MEMBER = UUID(int=0)


class Member(BaseModel):
    user_id: UUID
    role: Role
    active: bool


class AddMember(Command):
    email: Email
    role: Role


class MemberChange(Command):
    role: Role
    active: bool


def lock_members(session: Session, organization_id: UUID, admin_id: UUID) -> None:
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:org, 0))"),
        {
            "org": str(organization_id),
        },
    )
    role = session.scalar(
        text("""
        SELECT role FROM quantumguard.memberships
        WHERE organization_id = :org AND user_id = :user AND active
    """),
        {"org": organization_id, "user": admin_id},
    )
    if role != "admin":
        raise AccessError(403, "role_denied", "This action requires an administrator.")


@router.get("")
def members(request: Request, after: UUID = FIRST_MEMBER) -> list[Member]:
    with authorized(request, admin=True) as (session, principal):
        result = session.execute(
            text("""
            SELECT user_id, role, active FROM quantumguard.memberships
            WHERE organization_id = :org AND user_id > :after ORDER BY user_id LIMIT 100
        """),
            {"org": principal.organization_id, "after": after},
        ).mappings()
        return [Member.model_validate(row) for row in result]


@router.post("", status_code=201)
def add_member(payload: AddMember, request: Request) -> Member:
    with authorized(request, admin=True) as (session, principal):
        lock_members(session, principal.organization_id, principal.user_id)
        context_value(session, "email", payload.email)
        user_id = session.scalar(
            text("SELECT id FROM quantumguard.users WHERE email = :email"),
            {"email": payload.email},
        )
        context_value(session, "email")
        if user_id is None:
            raise not_found()
        row = (
            session.execute(
                text("""
            INSERT INTO quantumguard.memberships (organization_id, user_id, role)
            VALUES (:org, :user, :role) ON CONFLICT DO NOTHING RETURNING user_id, role, active
        """),
                {
                    "org": principal.organization_id,
                    "user": user_id,
                    "role": payload.role,
                },
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            raise AccessError(
                409, "already_a_member", "Update the existing membership instead."
            )
        audit(session, request, "membership.added", resource_id=user_id)
        return Member.model_validate(row)


@router.patch("/{user_id}")
def change_member(user_id: UUID, payload: MemberChange, request: Request) -> Member:
    with authorized(request, admin=True) as (session, principal):
        lock_members(session, principal.organization_id, principal.user_id)
        params = {
            "org": principal.organization_id,
            "user": user_id,
            **payload.model_dump(),
        }
        row = (
            session.execute(
                text("""
            UPDATE quantumguard.memberships SET role = :role, active = :active
            WHERE organization_id = :org AND user_id = :user RETURNING user_id, role, active
        """),
                params,
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            raise not_found()
        if (
            session.scalar(
                text("""
            SELECT 1 FROM quantumguard.memberships
            WHERE organization_id = :org AND role = 'admin' AND active LIMIT 1
        """),
                params,
            )
            is None
        ):
            raise AccessError(
                409,
                "last_admin",
                "The organization must retain an active administrator.",
            )
        audit(session, request, "membership.changed", resource_id=user_id)
        return Member.model_validate(row)
