"""Deterministic CycloneDX CBOM rendering from normalized observations."""

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from pydantic import TypeAdapter, ValidationError

from app.cbom.validation import SCHEMA_URI, SPEC_VERSION, InvalidCBOM, validate_cbom
from app.contracts import Snapshot
from app.scanner_contract import (
    Coverage,
    DiscoveryEvidence,
    DiscoveryWarning,
    FormatCoverage,
)

MAPPING_VERSION = "1"
CBOM_MEDIA_TYPE = "application/vnd.cyclonedx+json"
_SNAPSHOT_ADAPTER: TypeAdapter[Snapshot] = TypeAdapter(Snapshot)


@dataclass(frozen=True)
class CBOMCoverage:
    coverage: Coverage
    language_coverage: Sequence[FormatCoverage]
    warnings: Sequence[DiscoveryWarning]


def canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))


def _property(name: str, value: str) -> dict[str, str]:
    return {"name": f"quantumguard:{name}", "value": value}


def _component(observation: DiscoveryEvidence) -> dict[str, Any]:
    asset_digest = observation.asset_id.removeprefix("sha256:")
    component: dict[str, Any] = {
        "bom-ref": f"urn:quantumguard:asset:{observation.asset_type}:{asset_digest}",
        "type": "cryptographic-asset",
    }
    properties: list[dict[str, str]] = []
    if observation.algorithm_id is not None:
        component["name"] = observation.algorithm_id
        crypto: dict[str, Any] = {"assetType": "algorithm"}
        if observation.parameter_set is not None:
            crypto["algorithmProperties"] = {"parameterSetIdentifier": observation.parameter_set}
        properties.append(_property("purpose", observation.purpose))
    elif observation.library_id is not None:
        return {**component, "type": "library", "name": observation.library_id}
    elif observation.protocol is not None:
        name, *version_parts = observation.protocol.split("-")
        component["name"] = observation.protocol
        crypto = {
            "assetType": "protocol",
            "protocolProperties": {
                "type": "tls" if name == "tls" else "other",
                "version": ".".join(version_parts) if name == "tls" else f"{version_parts[0]}.0",
            },
        }
    elif observation.certificate is not None:
        certificate = observation.certificate
        component["name"] = "X.509 certificate"
        crypto = {
            "assetType": "certificate",
            "certificateProperties": {
                "certificateFormat": "X.509",
                "notValidBefore": certificate.not_before.isoformat().replace("+00:00", "Z"),
                "notValidAfter": certificate.not_after.isoformat().replace("+00:00", "Z"),
            },
        }
        properties.extend([
            _property("certificate:publicKeyAlgorithm", certificate.public_key_algorithm),
            _property("certificate:signatureAlgorithm", certificate.signature_algorithm),
            _property("certificate:isCA", "true" if certificate.is_ca else "false"),
        ])
    else:
        raise InvalidCBOM("The CBOM asset has no normalized payload.")

    if observation.key_size_bits is not None:
        properties.append(_property("keySizeBits", str(observation.key_size_bits)))
    if properties:
        component["properties"] = sorted(properties, key=lambda prop: prop["name"])
    component["cryptoProperties"] = crypto
    return component


def render_cbom(
    application_id: UUID,
    snapshot: str,
    observations: Iterable[DiscoveryEvidence],
    *,
    scan_coverage: CBOMCoverage | None = None,
) -> bytes:
    """Render a validated snapshot inventory from observations scoped by the caller."""
    try:
        snapshot = _SNAPSHOT_ADAPTER.validate_python(snapshot, strict=True)
    except ValidationError:
        raise InvalidCBOM("The CBOM requires an immutable snapshot identifier.") from None
    application = str(application_id)
    components: dict[str, dict[str, Any]] = {}
    for observation in observations:
        component = _component(observation)
        ref = component["bom-ref"]
        if components.setdefault(ref, component) != component:
            raise InvalidCBOM("The CBOM contains conflicting observations for one asset.")

    properties = [_property("mappingVersion", MAPPING_VERSION), _property("snapshot", snapshot)]
    if scan_coverage is not None:
        coverage = {
            "coverage": scan_coverage.coverage.model_dump(mode="json"),
            "language_coverage": [
                row.model_dump(mode="json")
                for row in sorted(scan_coverage.language_coverage, key=lambda row: row.language)
            ],
            "warnings": [
                warning.model_dump(mode="json")
                for warning in sorted(scan_coverage.warnings, key=lambda warning: (warning.code, warning.count))
            ],
        }
        status = "completed" if scan_coverage.coverage.traversal_complete else "partial"
        properties.extend([_property("coverage", canonical_json(coverage)), _property("scanStatus", status)])

    document = {
        "$schema": SCHEMA_URI,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application", "name": application,
                "bom-ref": f"urn:quantumguard:application:{application}",
            },
            "properties": sorted(properties, key=lambda prop: prop["name"]),
        },
        "components": [components[ref] for ref in sorted(components)],
    }
    validate_cbom(document)
    return (canonical_json(document) + "\n").encode("utf-8")
