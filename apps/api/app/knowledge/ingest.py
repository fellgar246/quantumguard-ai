"""Extract deterministic chunks from a verified local source snapshot."""

import json
from collections.abc import Iterator
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal, TypedDict
from unicodedata import normalize

from pypdf import PdfReader
from pypdf import __version__ as pypdf_version
from pypdf.errors import PyPdfError

from app.knowledge.manifest import ManifestError, SourceManifest, reject_duplicate_keys

PIPELINE_VERSION = "1.0.0"
CHUNK_CHARS = 1200
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
MAX_EXTRACTED_CHARS = 2_000_000
MAX_CHUNKS = 4096
MAX_PDF_PAGES = 512


class TextLocation(TypedDict):
    kind: Literal["text"]


class PDFLocation(TypedDict):
    kind: Literal["pdf_page"]
    page: int


class JSONLocation(TypedDict):
    kind: Literal["json_pointer"]
    pointer: str


type Location = TextLocation | PDFLocation | JSONLocation
type Section = tuple[Location, str]
type JSONValue = (
    str | int | float | bool | None | list[JSONValue] | dict[str, JSONValue]
)


class Chunk(TypedDict):
    id: str
    location: Location
    start: int
    end: int
    text: str
    text_sha256: str


class Parser(TypedDict):
    name: str
    version: str


class Coverage(TypedDict):
    sections: int
    empty_sections: list[Location]


class Ingestion(TypedDict):
    schema_version: Literal["1.0"]
    pipeline_version: str
    manifest: dict[str, str]
    source: dict[str, object]
    parser: Parser
    coverage: Coverage
    chunks: list[Chunk]


def canonical_json(value: object) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def text_digest(value: str) -> str:
    return "sha256:" + sha256(value.encode("utf-8")).hexdigest()


def normalized_text(value: str) -> str:
    return " ".join(normalize("NFC", value).split())


def pdf_sections(data: bytes) -> Iterator[Section]:
    with PdfReader(BytesIO(data), strict=True) as reader:
        if reader.is_encrypted:
            raise ManifestError(
                "Encrypted PDFs require an unencrypted approved edition."
            )
        if len(reader.pages) > MAX_PDF_PAGES:
            raise ManifestError("The PDF exceeds the ingestion page limit.")
        for number, page in enumerate(reader.pages, 1):
            yield (
                {"kind": "pdf_page", "page": number},
                normalized_text(page.extract_text()),
            )


def json_sections(value: JSONValue, pointer: str = "") -> Iterator[Section]:
    rendered = canonical_json(value)
    if len(rendered) > CHUNK_CHARS:
        if isinstance(value, dict):
            for key, member in sorted(value.items()):
                token = key.replace("~", "~0").replace("/", "~1")
                yield from json_sections(member, f"{pointer}/{token}")
            return
        if isinstance(value, list):
            for index, member in enumerate(value):
                yield from json_sections(member, f"{pointer}/{index}")
            return
    yield {"kind": "json_pointer", "pointer": pointer}, rendered


def parse_sections(data: bytes, media_type: str) -> tuple[Parser, Iterator[Section]]:
    if media_type == "text/plain":
        section: Section = ({"kind": "text"}, normalized_text(data.decode("utf-8")))
        return {"name": "utf8-text", "version": "1.0"}, iter((section,))
    if media_type == "application/json":
        value: JSONValue = json.loads(
            data.decode("utf-8"), object_pairs_hook=reject_duplicate_keys
        )
        return {"name": "json-pointer", "version": "1.0"}, json_sections(value)
    if media_type == "application/pdf":
        return {"name": "pypdf", "version": pypdf_version}, pdf_sections(data)
    raise ManifestError("The approved source media type has no offline parser.")


def spans(text: str) -> Iterator[tuple[int, int]]:
    start = 0
    while start < len(text):
        end = min(start + CHUNK_CHARS, len(text))
        if end < len(text):
            boundary = text.rfind(" ", start + CHUNK_CHARS // 2, end + 1)
            if boundary > start:
                end = boundary
        yield start, end
        start = end + 1 if end < len(text) and text[end] == " " else end


def collect_chunks(
    sections: Iterator[Section], identity: dict[str, object]
) -> tuple[list[Chunk], Coverage]:
    chunks: list[Chunk] = []
    coverage: Coverage = {"sections": 0, "empty_sections": []}
    extracted_chars = 0
    for location, text in sections:
        coverage["sections"] += 1
        if not text:
            coverage["empty_sections"].append(location)
            continue
        extracted_chars += len(text)
        if extracted_chars > MAX_EXTRACTED_CHARS:
            raise ManifestError("The source exceeds the extracted text limit.")
        for start, end in spans(text):
            if len(chunks) >= MAX_CHUNKS:
                raise ManifestError("The source exceeds the chunk count limit.")
            fragment = text[start:end]
            digest = text_digest(fragment)
            pin = {
                **identity,
                "location": location,
                "start": start,
                "end": end,
                "text_sha256": digest,
            }
            chunks.append(
                {
                    "id": text_digest(canonical_json(pin)),
                    "location": location,
                    "start": start,
                    "end": end,
                    "text": fragment,
                    "text_sha256": digest,
                }
            )
    if not chunks:
        raise ManifestError("The source yielded no text chunks.")
    return chunks, coverage


def ingest_snapshot(
    manifest: SourceManifest, source_id: str, version: str, snapshot: Path
) -> Ingestion:
    source, data = manifest.read_verified_snapshot(
        source_id, version, snapshot, max_bytes=MAX_SNAPSHOT_BYTES
    )
    try:
        parser, sections = parse_sections(data, source.artifact.media_type)
        chunks, coverage = collect_chunks(
            sections,
            {
                "pipeline_version": PIPELINE_VERSION,
                "manifest_kind": manifest.kind,
                "source_id": source.id,
                "source_version": source.version,
                "artifact_sha256": source.artifact.sha256,
                "parser": parser,
            },
        )
    except ManifestError:
        raise
    except (ValueError, PyPdfError, RecursionError):
        raise ManifestError("The verified source could not be parsed.") from None
    return {
        "schema_version": "1.0",
        "pipeline_version": PIPELINE_VERSION,
        "manifest": {
            "schema_version": manifest.schema_version,
            "version": manifest.version,
            "kind": manifest.kind,
        },
        "source": source.model_dump(mode="json"),
        "parser": parser,
        "coverage": coverage,
        "chunks": chunks,
    }


def write_ingestion(output: Path, result: Ingestion) -> None:
    """Publish one private local artifact without replacing different bytes."""
    data = (canonical_json(result) + "\n").encode("utf-8")
    with NamedTemporaryFile(
        dir=output.parent, prefix=".knowledge-", delete=False
    ) as staging:
        temporary = Path(staging.name)
        try:
            staging.write(data)
            staging.close()
            output.hardlink_to(temporary)
        except FileExistsError:
            if output.is_symlink() or not output.is_file():
                raise ManifestError(
                    "The ingestion output must be a local regular file."
                ) from None
            with output.open("rb") as stream:
                if stream.read(len(data) + 1) != data:
                    raise ManifestError(
                        "The output already holds a different ingestion result."
                    ) from None
        finally:
            temporary.unlink()
