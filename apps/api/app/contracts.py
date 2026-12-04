"""Shared version-one API primitives."""

from typing import Annotated

from pydantic import BaseModel, Field

API_PREFIX = "/api/v1"
CORRELATION_HEADER = "X-Correlation-ID"


class CursorQuery(BaseModel):
    cursor: Annotated[str, Field(min_length=1, max_length=2048)] | None = None
    limit: Annotated[int, Field(ge=1, le=100)] = 25
