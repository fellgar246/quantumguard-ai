"""Validate a curated source manifest and verify local snapshot bytes."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime
from hashlib import file_digest, sha256
from io import BufferedReader
from os import fstat
from pathlib import Path
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.scanner_contract import Digest

SourceID = Annotated[
    str, StringConstraints(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=80)
]
SourceVersion = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)
]
ManifestVersion = Annotated[
    str,
    StringConstraints(
        pattern=r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$", max_length=32
    ),
]
Text = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)
]
LicenseID = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9.+-]{0,95}$")
]
HttpsURL = Annotated[
    str,
    StringConstraints(
        pattern=r"^https://[a-z0-9-]+(?:\.[a-z0-9-]+)+/[^\s\\#]*$", max_length=2048
    ),
]
UtcTimestamp = Annotated[
    str,
    StringConstraints(
        pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$"
    ),
    Field(json_schema_extra={"format": "date-time"}),
]

MAX_MANIFEST_BYTES = 256 * 1024
SourceKind = Literal["official", "fixture"]


class ManifestError(ValueError):
    """A local file or manifest could not be verified."""


class ManifestRecord(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class UsagePolicy(ManifestRecord):
    license_id: LicenseID | None
    terms_url: HttpsURL | None
    local_processing: Literal["allowed", "denied", "unknown"]
    redistribution: Literal["metadata_only", "with_notices", "denied", "unknown"]
    conditions: Annotated[tuple[Text, ...], Field(min_length=1, max_length=12)]

    @model_validator(mode="after")
    def verify_permissions(self) -> Self:
        if self.local_processing == "allowed" and not (
            self.license_id and self.terms_url
        ):
            raise ValueError("Approved local processing requires a license and terms.")
        if self.redistribution == "with_notices" and self.local_processing != "allowed":
            raise ValueError(
                "Snapshot redistribution requires approved local processing."
            )
        return self


class Artifact(ManifestRecord):
    url: HttpsURL
    media_type: Annotated[
        str, StringConstraints(pattern=r"^[a-z0-9.+-]+/[a-z0-9.+-]+$", max_length=96)
    ]
    byte_size: Annotated[int, Field(gt=0)]
    sha256: Annotated[
        Digest, Field(description="SHA-256 over the original artifact bytes.")
    ]
    retrieved_at: UtcTimestamp


class Source(ManifestRecord):
    id: SourceID
    title: Text
    publisher: Text
    version: SourceVersion
    status: Literal["draft", "final", "superseded", "withdrawn"]
    published_on: date
    canonical_url: HttpsURL
    artifact: Artifact
    usage: UsagePolicy

    @model_validator(mode="after")
    def verify_retrieval_date(self) -> Self:
        if (
            datetime.fromisoformat(self.artifact.retrieved_at).date()
            < self.published_on
        ):
            raise ValueError("The artifact retrieval cannot precede publication.")
        return self


class SourceManifest(ManifestRecord):
    schema_version: Literal["1.0"]
    version: ManifestVersion
    kind: SourceKind
    sources: Annotated[tuple[Source, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def verify_sources(self) -> Self:
        if len({(source.id, source.version) for source in self.sources}) != len(
            self.sources
        ):
            raise ValueError("Each source and version pair must be unique.")
        for source in self.sources:
            urls = (source.canonical_url, source.artifact.url, source.usage.terms_url)
            for url in urls:
                if url is None:
                    continue
                host = urlsplit(url).hostname or ""
                if host.endswith(".example") != (self.kind == "fixture"):
                    raise ValueError(
                        "Fixture URLs must use .example and official URLs must use public host names."
                    )
        return self

    def verify_snapshot(self, source_id: str, version: str, snapshot: Path) -> Source:
        """Check an explicitly selected local file against a pinned entry."""
        source = self.approved_source(source_id, version)
        with _open_snapshot(source, snapshot) as stream:
            _verify_digest(source, file_digest(stream, "sha256").hexdigest())
        return source

    def read_verified_snapshot(
        self, source_id: str, version: str, snapshot: Path, *, max_bytes: int
    ) -> tuple[Source, bytes]:
        """Return the exact verified bytes for bounded local parsing."""
        source = self.approved_source(source_id, version)
        if source.artifact.byte_size > max_bytes:
            raise ManifestError("The snapshot exceeds the ingestion size limit.")
        with _open_snapshot(source, snapshot) as stream:
            data = stream.read(source.artifact.byte_size + 1)
        if len(data) != source.artifact.byte_size:
            raise ManifestError("The snapshot size differs from the expected size.")
        _verify_digest(source, sha256(data).hexdigest())
        return source, data

    def approved_source(self, source_id: str, version: str) -> Source:
        source = next(
            (
                item
                for item in self.sources
                if (item.id, item.version) == (source_id, version)
            ),
            None,
        )
        if source is None:
            raise ManifestError(
                "The source and version are not in the trusted manifest."
            )
        if source.usage.local_processing != "allowed":
            raise ManifestError("The source does not permit local processing.")
        return source


@contextmanager
def _open_snapshot(source: Source, snapshot: Path) -> Iterator[BufferedReader]:
    if not snapshot.is_file():
        raise ManifestError("The snapshot must be a local regular file.")
    with snapshot.open("rb") as stream:
        if fstat(stream.fileno()).st_size != source.artifact.byte_size:
            raise ManifestError("The snapshot size differs from the expected size.")
        yield stream


def _verify_digest(source: Source, digest: str) -> None:
    if f"sha256:{digest}" != source.artifact.sha256:
        raise ManifestError("The snapshot SHA-256 does not match the manifest.")


def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ManifestError("Duplicate JSON keys are not allowed.")
    return values


def load_manifest(path: Path) -> SourceManifest:
    """Load an operator-reviewed JSON manifest from a local file."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestError("The source manifest exceeds the size limit.")
    try:
        json.loads(raw, object_pairs_hook=reject_duplicate_keys)
        return SourceManifest.model_validate_json(raw)
    except ManifestError:
        raise
    except ValueError:
        raise ManifestError(
            "The source manifest does not match the versioned contract."
        ) from None
