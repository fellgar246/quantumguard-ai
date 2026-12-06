import copy
import json
import shutil
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import UUID

from pydantic import ValidationError
from referencing.exceptions import Unresolvable

from app.cbom import render_cbom
from app.cbom.validation import (
    SCHEMA_DIR,
    SCHEMA_FILES,
    InvalidCBOM,
    _schema_validator,
    validate_cbom,
)
from app.scanner_contract import DiscoveryEvidence

APPLICATION = UUID("00000000-0000-4000-8000-000000000001")
SNAPSHOT = "commit:" + "5" * 40
GOLDEN = Path(__file__).parent / "fixtures" / "cbom" / "inventory-1.7.json"
PATH = "source/" + "b" * 64 + ".py"
EVIDENCE_HASH = "sha256:" + "a" * 64
RULE = "DISC-SYNTHETIC-001"


def observation(**fields: Any) -> DiscoveryEvidence:
    source = {
        "path": PATH, "line_start": 17, "line_end": 17,
        "operation": "unknown", "purpose": "unknown", "key_size_bits": None,
        "language": "python", "confidence": "high", "rule_id": RULE, "evidence_hash": EVIDENCE_HASH,
        **fields,
    }
    return DiscoveryEvidence.model_validate_json(json.dumps(source))


def inventory() -> list[DiscoveryEvidence]:
    return [
        observation(
            asset_type="algorithm", asset_id="sha256:" + "1" * 64, algorithm_id="ecdsa",
            parameter_set="p-256", key_size_bits=256, operation="sign", purpose="signature",
            detection_method="ast", usage_level="observed_call",
        ),
        observation(
            asset_type="library", asset_id="sha256:" + "2" * 64, library_id="pypi:cryptography",
            detection_method="manifest", usage_level="declared_dependency",
        ),
        observation(
            asset_type="tls_protocol", asset_id="sha256:" + "3" * 64, protocol="tls-1-3",
            operation="protocol_configuration", detection_method="configuration", usage_level="configured",
        ),
        observation(
            asset_type="certificate", asset_id="sha256:" + "4" * 64, key_size_bits=256,
            operation="certificate_metadata", detection_method="certificate", usage_level="configured",
            certificate={
                "public_key_algorithm": "ecdsa", "signature_algorithm": "ecdsa-sha256", "is_ca": False,
                "not_before": "2025-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
            },
        ),
    ]


class CBOMTests(unittest.TestCase):
    def setUp(self) -> None:
        network = patch("socket.socket", side_effect=AssertionError("CBOM tests must keep sockets closed."))
        network.start()
        self.addCleanup(network.stop)
        self.golden = json.loads(GOLDEN.read_text(encoding="utf-8"))

    def test_vendored_files_match_their_digests(self) -> None:
        expected = {"LICENSE", *SCHEMA_FILES}
        found: set[str] = set()
        for line in (SCHEMA_DIR / "SHA256SUMS").read_text(encoding="ascii").splitlines():
            digest, filename = line.split()
            with self.subTest(filename=filename):
                self.assertIn(filename, expected)
                self.assertEqual(sha256((SCHEMA_DIR / filename).read_bytes()).hexdigest(), digest)
                self.assertNotIn(filename, found)
                found.add(filename)
        self.assertEqual(found, expected)

    def test_corrupt_schema_is_rejected_before_validation(self) -> None:
        _schema_validator.cache_clear()
        self.addCleanup(_schema_validator.cache_clear)
        with tempfile.TemporaryDirectory() as temporary:
            schemas = Path(temporary) / "schemas"
            shutil.copytree(SCHEMA_DIR, schemas)
            (schemas / "spdx.schema.json").write_text("{}", encoding="utf-8")
            with (
                patch("app.cbom.validation.SCHEMA_DIR", schemas),
                self.assertRaisesRegex(RuntimeError, "failed checksum verification"),
            ):
                validate_cbom(self.golden)

    def test_mixed_inventory_matches_golden_and_excludes_source_evidence(self) -> None:
        body = render_cbom(APPLICATION, SNAPSHOT, inventory())
        self.assertEqual(json.loads(body), self.golden)
        for private_value in (PATH, EVIDENCE_HASH, RULE, "line_start", "observed_call"):
            self.assertNotIn(private_value.encode(), body)

    def test_reordering_and_duplicate_observations_preserve_exact_bytes(self) -> None:
        assets = inventory()
        duplicate = assets[0].model_copy(update={"line_start": 23, "line_end": 23, "rule_id": "DISC-SYNTHETIC-002"})
        self.assertEqual(
            render_cbom(APPLICATION, SNAPSHOT, assets),
            render_cbom(APPLICATION, SNAPSHOT, [duplicate, *reversed(assets)]),
        )

    def test_refs_hold_across_snapshots_and_keep_application_identity(self) -> None:
        later = json.loads(render_cbom(APPLICATION, "sha256:" + "6" * 64, inventory()))
        other = json.loads(render_cbom(UUID(int=2), SNAPSHOT, inventory()))
        self.assertEqual(later["components"], self.golden["components"])
        self.assertEqual(later["metadata"]["component"], self.golden["metadata"]["component"])
        self.assertNotEqual(later["metadata"]["properties"], self.golden["metadata"]["properties"])
        self.assertEqual(other["components"], self.golden["components"])
        self.assertNotEqual(other["metadata"]["component"]["bom-ref"], self.golden["metadata"]["component"]["bom-ref"])

    def test_empty_inventory_and_legacy_ssl_are_valid(self) -> None:
        self.assertEqual(json.loads(render_cbom(APPLICATION, SNAPSHOT, []))["components"], [])
        ssl = observation(
            asset_type="tls_protocol", asset_id="sha256:" + "7" * 64, protocol="ssl-3",
            operation="protocol_configuration", detection_method="configuration", usage_level="configured",
        )
        component = json.loads(render_cbom(APPLICATION, SNAPSHOT, [ssl]))["components"][0]
        self.assertEqual(component["name"], "ssl-3")
        self.assertEqual(component["cryptoProperties"]["protocolProperties"], {"type": "other", "version": "3.0"})

    def test_external_schema_references_resolve_locally(self) -> None:
        self.golden["signature"] = {"algorithm": "ES256", "value": "dGVzdA"}
        self.golden["metadata"]["licenses"] = [{"license": {"id": "MIT"}}]
        parameters = self.golden["components"][0]["cryptoProperties"]["algorithmProperties"]
        parameters["algorithmFamily"] = "ECDSA"
        parameters["ellipticCurve"] = "nist/P-256"
        validate_cbom(self.golden)

        for change in ("signature", "spdx", "cryptography"):
            with self.subTest(reference=change):
                invalid = copy.deepcopy(self.golden)
                if change == "signature":
                    invalid["signature"] = {"algorithm": "ES256"}
                elif change == "spdx":
                    invalid["metadata"]["licenses"] = [{"license": {"id": "Unknown-License"}}]
                else:
                    invalid["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = "Unknown-Family"
                with self.assertRaisesRegex(InvalidCBOM, "failed CycloneDX schema validation"):
                    validate_cbom(invalid)

    def test_unregistered_schema_reference_fails_without_a_fetch(self) -> None:
        validator = _schema_validator().evolve(schema={"$ref": "https://example.invalid/schema.json"})
        with self.assertRaises(Unresolvable):
            validator.validate({})

    def test_invalid_schema_fields_are_rejected(self) -> None:
        for name, value in (("bomFormat", "Other"), ("specVersion", "1.6"), ("privateKey", "synthetic-secret")):
            with self.subTest(field=name):
                invalid = {**self.golden, name: value}
                with self.assertRaises(InvalidCBOM) as raised:
                    validate_cbom(invalid)
                self.assertNotIn(str(value), str(raised.exception))

        for name, crypto_value in (("assetType", "library"), ("algorithmProperties", {"parameterSetIdentifier": 256})):
            with self.subTest(crypto_field=name):
                invalid = copy.deepcopy(self.golden)
                invalid["components"][0]["cryptoProperties"][name] = crypto_value
                with self.assertRaises(InvalidCBOM):
                    validate_cbom(invalid)

        self.golden["components"][1]["cryptoProperties"]["certificateProperties"]["notValidAfter"] = "2025-13-40"
        with self.assertRaises(InvalidCBOM):
            validate_cbom(self.golden)

    def test_bad_snapshot_and_extra_observation_fields_are_rejected(self) -> None:
        with self.assertRaisesRegex(InvalidCBOM, "requires an immutable snapshot identifier"):
            render_cbom(APPLICATION, "synthetic-secret", inventory())
        source = inventory()[0].model_dump(mode="json")
        source["private_key"] = "synthetic-secret"
        with self.assertRaises(ValidationError):
            DiscoveryEvidence.model_validate_json(json.dumps(source))

    def test_conflicting_observations_and_duplicate_component_refs_are_rejected(self) -> None:
        assets = inventory()
        conflict = assets[0].model_copy(update={"purpose": "encryption"})
        with self.assertRaisesRegex(InvalidCBOM, "conflicting observations"):
            render_cbom(APPLICATION, SNAPSHOT, [*assets, conflict])
        self.golden["components"][0]["bom-ref"] = self.golden["metadata"]["component"]["bom-ref"]
        with self.assertRaisesRegex(InvalidCBOM, "duplicate component references"):
            validate_cbom(self.golden)

    def test_dependency_sources_and_targets_must_be_local(self) -> None:
        root = self.golden["metadata"]["component"]["bom-ref"]
        library = self.golden["components"][2]["bom-ref"]
        self.golden["dependencies"] = [{"ref": root, "dependsOn": [library]}]
        validate_cbom(self.golden)

        for field in ("ref", "dependsOn", "provides"):
            with self.subTest(field=field):
                invalid = copy.deepcopy(self.golden)
                invalid["dependencies"][0][field] = "missing" if field == "ref" else ["missing"]
                with self.assertRaisesRegex(InvalidCBOM, "dangling dependency reference"):
                    validate_cbom(invalid)

        self.golden["dependencies"].append({"ref": root, "dependsOn": []})
        with self.assertRaisesRegex(InvalidCBOM, "duplicate dependency sources"):
            validate_cbom(self.golden)
