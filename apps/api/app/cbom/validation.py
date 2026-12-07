"""Local schema and reference checks for the flat QuantumGuard CBOM."""

import json
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, ValidationError
from referencing import Registry, Resource
from referencing.exceptions import Unresolvable

SPEC_VERSION = "1.7"
SCHEMA_FILENAME = f"bom-{SPEC_VERSION}.schema.json"
SCHEMA_URI = f"http://cyclonedx.org/schema/{SCHEMA_FILENAME}"
SCHEMA_DIR = Path(__file__).parent / "schema" / SPEC_VERSION
SCHEMA_FILES = (SCHEMA_FILENAME, "cryptography-defs.schema.json", "jsf-0.82.schema.json", "spdx.schema.json")
SCHEMA_BUNDLE_DIGEST = "sha256:87a42be01666adfdc79d37f2038e09b076df20a93860fe586f55883cab1581e4"


class InvalidCBOM(ValueError):
    """An invalid artifact or conflicting asset identity."""


@lru_cache(maxsize=1)
def _schema_validator() -> Draft7Validator:
    checksums = {}
    for line in (SCHEMA_DIR / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, filename = line.split()
        checksums[filename] = digest

    schemas = {}
    for filename in SCHEMA_FILES:
        data = (SCHEMA_DIR / filename).read_bytes()
        if sha256(data).hexdigest() != checksums.get(filename):
            raise RuntimeError("A vendored CycloneDX schema failed checksum verification.")
        schema = json.loads(data)
        if schema["$id"] != f"http://cyclonedx.org/schema/{filename}":
            raise RuntimeError("A vendored CycloneDX schema has an unexpected identifier.")
        schemas[filename] = schema

    bundle = json.dumps({name: f"sha256:{checksums[name]}" for name in SCHEMA_FILES}, sort_keys=True, separators=(",", ":"))
    if f"sha256:{sha256(bundle.encode()).hexdigest()}" != SCHEMA_BUNDLE_DIGEST:
        raise RuntimeError("The vendored CycloneDX schema bundle does not match its profile.")

    registry: Registry[Any] = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in schemas.values()
    )
    return Draft7Validator(
        schemas[SCHEMA_FILENAME], registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER,
    )


def validate_cbom(document: dict[str, Any]) -> None:
    """Validate a 1.7 document and the references in its flat component graph."""
    if document.get("specVersion") != SPEC_VERSION:
        raise InvalidCBOM("The CBOM requires CycloneDX 1.7.")
    try:
        _schema_validator().validate(document)
    except (ValidationError, Unresolvable):
        raise InvalidCBOM("The CBOM failed CycloneDX schema validation.") from None

    components = document.get("components", [])
    application = document.get("metadata", {}).get("component", {})
    refs = [component["bom-ref"] for component in [application, *components] if "bom-ref" in component]
    known_refs = set(refs)
    if len(refs) != len(known_refs):
        raise InvalidCBOM("The CBOM contains duplicate component references.")

    sources: set[str] = set()
    for dependency in document.get("dependencies", []):
        source = dependency["ref"]
        targets = [*dependency.get("dependsOn", []), *dependency.get("provides", [])]
        if source not in known_refs or not known_refs.issuperset(targets):
            raise InvalidCBOM("The CBOM contains a dangling dependency reference.")
        if source in sources:
            raise InvalidCBOM("The CBOM contains duplicate dependency sources.")
        sources.add(source)
