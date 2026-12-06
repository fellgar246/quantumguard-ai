"""Shared version-one API primitives."""

from base64 import b64decode, urlsafe_b64encode
from hmac import compare_digest, digest
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, Field

from app.access import AccessError, Principal

API_PREFIX = "/api/v1"
CORRELATION_HEADER = "X-Correlation-ID"
Cursor = Annotated[str, Field(min_length=1, max_length=2048)]
Snapshot = Annotated[str, Field(pattern=r"^(commit:[a-f0-9]{40}|sha256:[a-f0-9]{64})$")]


class CursorQuery(BaseModel):
    cursor: Cursor | None = None
    limit: Annotated[int, Field(ge=1, le=100)] = 25


def cursor_signature(principal: Principal, key: str, position: UUID | str) -> bytes:
    return digest(
        bytes.fromhex(principal.token_digest),
        f"{principal.organization_id}/{key}/{position}".encode(),
        "sha256",
    )


def encode_uuid_cursor(position: UUID, principal: Principal, key: str) -> str:
    return (
        urlsafe_b64encode(position.bytes + cursor_signature(principal, key, position))
        .decode("ascii")
        .rstrip("=")
    )


def decode_uuid_cursor(cursor: str, principal: Principal, key: str) -> UUID | None:
    try:
        raw = b64decode(
            cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True
        )
        if len(raw) == 48:
            position = UUID(bytes=raw[:16])
            if compare_digest(raw[16:], cursor_signature(principal, key, position)):
                return position
    except ValueError:
        pass
    return None


def encode_text_cursor(position: str, principal: Principal, key: str) -> str:
    return (
        urlsafe_b64encode(
            position.encode("ascii") + cursor_signature(principal, key, position)
        )
        .decode("ascii")
        .rstrip("=")
    )


def decode_text_cursor(cursor: str, principal: Principal, key: str) -> str | None:
    try:
        raw = b64decode(
            cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True
        )
        position = raw[:-32].decode("ascii")
        if compare_digest(raw[-32:], cursor_signature(principal, key, position)):
            return position
    except ValueError:
        pass
    return None


def invalid_cursor() -> AccessError:
    return AccessError(
        422, "invalid_cursor", "Use a cursor from this list in the current workspace."
    )
