"""Contracts for scoped retrieval and reproducible citations."""

from datetime import date
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from app.knowledge.ingest import CHUNK_CHARS, MAX_EXTRACTED_CHARS
from app.knowledge.manifest import (
    HttpsURL,
    ManifestRecord,
    ManifestVersion,
    Source,
    SourceID,
    SourceKind,
    SourceVersion,
)
from app.scanner_contract import Digest

MAX_TOP_K = 20
MAX_EMBEDDING_DIMENSIONS = 2000

EmbeddingID = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9.:-]{0,127}$")]


class SourceFilter(ManifestRecord):
    source_id: SourceID
    version: SourceVersion | None = None


class RetrievalQuery(ManifestRecord):
    schema_version: Literal["1.0"] = "1.0"
    query: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)
    ] = Field(repr=False)
    top_k: Annotated[int, Field(ge=1, le=MAX_TOP_K)] = 5
    sources: Annotated[tuple[SourceFilter, ...], Field(max_length=16)] = ()
    effective_on: date | None = None

    @model_validator(mode="after")
    def unique_source_filters(self) -> Self:
        if len({source.source_id for source in self.sources}) != len(self.sources):
            raise ValueError("Each source ID can be filtered once.")
        return self

    def includes_source(
        self,
        source: Source,
        *,
        kind: SourceKind,
        active: bool,
        text_retained: bool,
        evaluated_on: date,
    ) -> bool:
        """Use the current activation state and the trusted UTC evaluation date."""
        cutoff = min(self.effective_on or evaluated_on, evaluated_on)
        return (
            kind == "official"
            and active
            and text_retained
            and source.status == "final"
            and source.usage.local_processing == "allowed"
            and source.published_on <= cutoff
            and (
                not self.sources
                or any(
                    item.source_id == source.id
                    and (item.version is None or item.version == source.version)
                    for item in self.sources
                )
            )
        )


class EmbeddingProfile(ManifestRecord):
    provider: SourceID
    model: EmbeddingID
    revision: ManifestVersion
    dimensions: Annotated[int, Field(ge=1, le=MAX_EMBEDDING_DIMENSIONS)]
    metric: Literal["cosine"] = "cosine"


class Embedding(ManifestRecord):
    profile: EmbeddingProfile
    vector: Annotated[
        tuple[Annotated[float, Field(allow_inf_nan=False)], ...],
        Field(min_length=1, max_length=MAX_EMBEDDING_DIMENSIONS, repr=False),
    ]

    @model_validator(mode="after")
    def verify_vector(self) -> Self:
        if len(self.vector) != self.profile.dimensions:
            raise ValueError("The vector dimension must match its embedding profile.")
        if not any(self.vector):
            raise ValueError("Cosine embeddings must have a nonzero vector.")
        return self


class RetrievalIndex(ManifestRecord):
    index_id: UUID
    corpus_sha256: Digest
    ranking_version: ManifestVersion
    embedding: EmbeddingProfile

    def matches(
        self, *, corpus_sha256: str, embedding: EmbeddingProfile, ranking_version: str
    ) -> bool:
        return (
            self.corpus_sha256 == corpus_sha256
            and self.embedding == embedding
            and self.ranking_version == ranking_version
        )


class TextAnchor(ManifestRecord):
    kind: Literal["text"]


class PDFAnchor(ManifestRecord):
    kind: Literal["pdf_page"]
    page: Annotated[int, Field(ge=1)]


class JSONAnchor(ManifestRecord):
    kind: Literal["json_pointer"]
    pointer: Annotated[str, StringConstraints(pattern=r"^(?:/(?:[^~/]|~[01])*)*$")]


type CitationAnchor = Annotated[
    TextAnchor | PDFAnchor | JSONAnchor, Field(discriminator="kind")
]


class Citation(ManifestRecord):
    source_id: SourceID
    source_version: SourceVersion
    canonical_url: HttpsURL
    artifact_sha256: Digest
    chunk_id: Digest
    text_sha256: Digest
    location: CitationAnchor
    start: Annotated[int, Field(ge=0, lt=MAX_EXTRACTED_CHARS)]
    end: Annotated[int, Field(gt=0, le=MAX_EXTRACTED_CHARS)]

    @model_validator(mode="after")
    def valid_offsets(self) -> Self:
        if not 0 < self.end - self.start <= CHUNK_CHARS:
            raise ValueError("Citation offsets must describe a nonempty B17 chunk.")
        return self


class Matches(ManifestRecord):
    schema_version: Literal["1.0"] = "1.0"
    status: Literal["matched"]
    index: RetrievalIndex
    citations: Annotated[
        tuple[Citation, ...], Field(min_length=1, max_length=MAX_TOP_K)
    ]

    @model_validator(mode="after")
    def unique_citations(self) -> Self:
        if len({citation.chunk_id for citation in self.citations}) != len(
            self.citations
        ):
            raise ValueError("Each matched chunk can be cited once.")
        return self


class NoEvidence(ManifestRecord):
    schema_version: Literal["1.0"] = "1.0"
    status: Literal["no_evidence"]
    index: RetrievalIndex
    citations: tuple[()]


class RetrievalUnavailable(ManifestRecord):
    schema_version: Literal["1.0"] = "1.0"
    status: Literal["unavailable"]
    reason: Literal["index_unavailable", "index_incompatible"]
    citations: tuple[()]


type RetrievalResult = Annotated[
    Matches | NoEvidence | RetrievalUnavailable, Field(discriminator="status")
]


def retrieval_schema(kind: Literal["request", "result"]) -> dict[str, object]:
    schema = (
        RetrievalQuery.model_json_schema()
        if kind == "request"
        else TypeAdapter(RetrievalResult).json_schema()
    )
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", **schema}
