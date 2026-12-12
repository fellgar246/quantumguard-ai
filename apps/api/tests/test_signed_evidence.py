"""Offline contract and verification tests for B24 signed evidence."""

import base64
import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import TestCase

from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.evidence.contracts import (
    MAX_MANIFEST_BYTES,
    ArtifactDescriptor,
    DetachedSignature,
    EvidenceManifest,
    ManifestSigner,
    ManifestSizeError,
    canonical_manifest_bytes,
    manifest_digest,
    manifest_schema,
    parse_detached_signature,
    parse_manifest,
    signature_schema,
)
from app.evidence.signing import MockEvidenceSigner, verify_signed_evidence
from app.evidence.trust import (
    KeyTrustError,
    TrustedKey,
    TrustedKeyRegistry,
    parse_trusted_keys,
    trusted_key_schema,
)
from app.knowledge.manifest import ManifestError

FIXTURES = Path(__file__).parent / "fixtures" / "evidence"
MANIFEST_RAW = (FIXTURES / "manifest.v1.json").read_bytes()
CANONICAL_RAW = (FIXTURES / "manifest-canonical.v1.json").read_bytes()
SIGNATURE_RAW = (FIXTURES / "signature.v1.json").read_bytes()
TRUSTED_KEYS_RAW = (FIXTURES / "trusted-keys.v1.json").read_bytes()
MUTATIONS: list[dict[str, Any]] = json.loads(
    (FIXTURES / "mutation-cases.v1.json").read_text(encoding="utf-8")
)
ARTIFACTS: dict[str, bytes] = {
    "cbom-diff": (FIXTURES / "artifacts" / "cbom-diff.v1.json").read_bytes(),
    "lab-patch": (FIXTURES / "artifacts" / "lab-patch.v1.diff").read_bytes(),
    "reassessment-summary": (
        FIXTURES / "artifacts" / "reassessment-summary.v1.json"
    ).read_bytes(),
}


def apply_mutation(document: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    updated = copy.deepcopy(document)
    *parents, key = case["path"]
    container: Any = updated
    for segment in parents:
        container = container[segment]
    match case["operation"]:
        case "set":
            container[key] = case["value"]
        case "reverse":
            container[key].reverse()
        case "delete":
            del container[key]
        case _:
            raise ValueError(f"Unsupported mutation operation: {case['operation']}")
    return updated


class SignedEvidenceContractTests(TestCase):
    def setUp(self) -> None:
        self.registry = parse_trusted_keys(TRUSTED_KEYS_RAW)
        self.signer = MockEvidenceSigner()

    def test_valid_golden_bundle_verifies_as_simulated_and_matches_schemas(self) -> None:
        manifest = parse_manifest(MANIFEST_RAW)
        signature = parse_detached_signature(SIGNATURE_RAW)
        self.assertEqual(canonical_manifest_bytes(manifest), CANONICAL_RAW)
        self.assertLessEqual(len(CANONICAL_RAW), MAX_MANIFEST_BYTES)
        self.assertEqual(manifest_digest(manifest), signature.manifest_sha256)

        for schema, payload in (
            (manifest_schema(), json.loads(MANIFEST_RAW)),
            (signature_schema(), json.loads(SIGNATURE_RAW)),
        ):
            Draft202012Validator.check_schema(schema)
            Draft202012Validator(
                schema, format_checker=Draft202012Validator.FORMAT_CHECKER
            ).validate(payload)
        key_schema = trusted_key_schema()
        Draft202012Validator.check_schema(key_schema)
        key_validator = Draft202012Validator(
            key_schema, format_checker=Draft202012Validator.FORMAT_CHECKER
        )
        for entry in json.loads(TRUSTED_KEYS_RAW):
            key_validator.validate(entry)

        result = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=SIGNATURE_RAW,
            artifacts=ARTIFACTS,
            registry=self.registry,
        )
        self.assertEqual(result.status, "verified_simulated")
        self.assertTrue(result.verified)
        self.assertFalse(result.verified_pqc)
        self.assertEqual(result.mode, "simulated")
        self.assertEqual(result.provider, "mock")
        self.assertEqual(result.algorithm, "MOCK_HMAC_SHA256")
        self.assertEqual(result.key_id, "mock:local-sim-active-v1")
        self.assertEqual(result.key_status, "active")
        self.assertEqual(result.manifest_bytes_length, len(CANONICAL_RAW))
        self.assertEqual(result.reason, "ok_simulated")
        self.assertEqual(len(result.artifact_checks), 3)
        self.assertTrue(all(check.matched for check in result.artifact_checks))

        # No secret or private key fields exist in any fixture or schema.
        for blob in (MANIFEST_RAW, SIGNATURE_RAW, TRUSTED_KEYS_RAW):
            lowered = blob.decode("utf-8").lower()
            for forbidden in ("private_key", "secret_key", "hmac_secret"):
                self.assertNotIn(forbidden, lowered)

    def test_equivalent_reordering_and_wire_formatting_preserve_signed_bytes(
        self,
    ) -> None:
        raw_obj = json.loads(MANIFEST_RAW)
        reordered = copy.deepcopy(raw_obj)
        reordered["artifacts"].reverse()
        reordered["subject"]["related_ids"].reverse()
        reordered["created_at"] = "2026-12-11T06:05:00-06:00"
        reordered["manifest_id"] = reordered["manifest_id"].upper()

        pretty_unsorted = json.dumps(reordered, indent=4, sort_keys=False)
        compact_escaped = json.dumps(
            reordered, separators=(",", ":"), ensure_ascii=True
        )
        self.assertNotEqual(pretty_unsorted, compact_escaped)

        for variant in (pretty_unsorted, compact_escaped):
            result = verify_signed_evidence(
                manifest_raw=variant,
                signature_raw=SIGNATURE_RAW,
                artifacts=ARTIFACTS,
                registry=self.registry,
            )
            self.assertEqual(result.status, "verified_simulated")
            self.assertTrue(result.verified)
            self.assertFalse(result.verified_pqc)

    def test_mutation_cases_preserve_or_invalidate_canonical_bytes_and_signature(
        self,
    ) -> None:
        baseline = json.loads(MANIFEST_RAW)
        for case in MUTATIONS:
            with self.subTest(case=case["name"]):
                mutated = apply_mutation(baseline, case)
                mutated_raw = json.dumps(mutated)
                parsed = parse_manifest(mutated_raw)
                actual_changed = canonical_manifest_bytes(parsed) != CANONICAL_RAW
                self.assertEqual(actual_changed, case["changes_bytes"])

                result = verify_signed_evidence(
                    manifest_raw=mutated_raw,
                    signature_raw=SIGNATURE_RAW,
                    artifacts=ARTIFACTS,
                    registry=self.registry,
                )
                if case["changes_bytes"]:
                    self.assertFalse(result.verified)
                    self.assertFalse(result.verified_pqc)
                    self.assertEqual(result.status, "invalid")
                else:
                    self.assertEqual(result.status, "verified_simulated")
                    self.assertTrue(result.verified)

    def test_artifact_tampering_size_mismatch_and_missing_artifact_fail_closed(
        self,
    ) -> None:
        # 1-byte flip keeping exact same length -> artifact_hash_mismatch
        tampered_same_size = dict(ARTIFACTS)
        original = ARTIFACTS["lab-patch"]
        tampered_same_size["lab-patch"] = original.replace(b"sha256", b"sha384")
        self.assertEqual(len(tampered_same_size["lab-patch"]), len(original))
        result_hash = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=SIGNATURE_RAW,
            artifacts=tampered_same_size,
            registry=self.registry,
        )
        self.assertEqual(result_hash.status, "invalid")
        self.assertEqual(result_hash.reason, "artifact_hash_mismatch")
        self.assertFalse(result_hash.verified)

        # Appended byte -> artifact_size_mismatch
        tampered_size = dict(ARTIFACTS)
        tampered_size["cbom-diff"] = ARTIFACTS["cbom-diff"] + b"\n"
        result_size = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=SIGNATURE_RAW,
            artifacts=tampered_size,
            registry=self.registry,
        )
        self.assertEqual(result_size.status, "invalid")
        self.assertEqual(result_size.reason, "artifact_size_mismatch")
        self.assertFalse(result_size.verified)

        # Missing artifact -> artifact_missing
        missing = {k: v for k, v in ARTIFACTS.items() if k != "reassessment-summary"}
        result_missing = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=SIGNATURE_RAW,
            artifacts=missing,
            registry=self.registry,
        )
        self.assertEqual(result_missing.status, "invalid")
        self.assertEqual(result_missing.reason, "artifact_missing")
        self.assertFalse(result_missing.verified)

    def test_invalid_signature_and_duplicate_json_keys_fail_closed(self) -> None:
        # Flip one bit in the decoded signature bytes
        sig_obj = json.loads(SIGNATURE_RAW)
        raw_sig = bytearray(base64.b64decode(sig_obj["signature_b64"]))
        raw_sig[0] ^= 0xFF
        sig_obj["signature_b64"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
        bad_sig_result = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=json.dumps(sig_obj),
            artifacts=ARTIFACTS,
            registry=self.registry,
        )
        self.assertEqual(bad_sig_result.status, "invalid")
        self.assertEqual(bad_sig_result.reason, "signature_invalid")
        self.assertFalse(bad_sig_result.verified)

        # Wrong manifest_id in detached signature
        wrong_id_sig = json.loads(SIGNATURE_RAW) | {
            "manifest_id": "10000000-0000-4000-8000-000000000099"
        }
        wrong_id_result = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=json.dumps(wrong_id_sig),
            artifacts=ARTIFACTS,
            registry=self.registry,
        )
        self.assertEqual(wrong_id_result.status, "invalid")
        self.assertEqual(wrong_id_result.reason, "manifest_id_mismatch")

        # Duplicate JSON key in manifest
        dup_manifest = MANIFEST_RAW.replace(
            b'"schema_version": "1.0"',
            b'"schema_version": "1.0", "schema_version": "1.0"',
        )
        dup_result = verify_signed_evidence(
            manifest_raw=dup_manifest,
            signature_raw=SIGNATURE_RAW,
            artifacts=ARTIFACTS,
            registry=self.registry,
        )
        self.assertEqual(dup_result.status, "invalid")
        self.assertEqual(dup_result.reason, "duplicate_manifest_keys")

        # Duplicate JSON key in detached signature
        dup_sig = SIGNATURE_RAW.replace(
            b'"schema_version": "1.0"',
            b'"schema_version": "1.0", "schema_version": "1.0"',
        )
        dup_sig_result = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=dup_sig,
            artifacts=ARTIFACTS,
            registry=self.registry,
        )
        self.assertEqual(dup_sig_result.status, "invalid")
        self.assertEqual(dup_sig_result.reason, "duplicate_signature_keys")

    def test_key_trust_unknown_revoked_retired_and_tenant_scope(self) -> None:
        base_manifest = parse_manifest(MANIFEST_RAW)

        # Unknown key: remove active key from registry
        empty_registry = TrustedKeyRegistry(())
        unknown = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=SIGNATURE_RAW,
            artifacts=ARTIFACTS,
            registry=empty_registry,
        )
        self.assertEqual(unknown.status, "untrusted_key")
        self.assertEqual(unknown.reason, "key_unknown")
        self.assertFalse(unknown.verified)

        # Revoked key: sign while active, then verify against registry where key is revoked
        revoked_key = TrustedKey(
            key_id="mock:local-sim-active-v1",
            provider="mock",
            mode="simulated",
            algorithm="MOCK_HMAC_SHA256",
            status="revoked",
            created_at=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
            revoked_at=datetime(2026, 12, 11, 13, 0, tzinfo=UTC),
        )
        revoked_registry = TrustedKeyRegistry((revoked_key,))
        revoked_result = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=SIGNATURE_RAW,
            artifacts=ARTIFACTS,
            registry=revoked_registry,
        )
        self.assertEqual(revoked_result.status, "untrusted_key")
        self.assertEqual(revoked_result.reason, "key_revoked")
        self.assertFalse(revoked_result.verified)

        # Signing with a revoked or retired key is refused
        revoked_manifest = base_manifest.model_copy(
            update={
                "signer": ManifestSigner(
                    key_id="mock:local-sim-revoked-v1",
                    provider="mock",
                    mode="simulated",
                    algorithm="MOCK_HMAC_SHA256",
                )
            }
        )
        with self.assertRaises(KeyTrustError) as revoked_exc:
            self.signer.sign(revoked_manifest, self.registry)
        self.assertEqual(revoked_exc.exception.code, "key_revoked")

        retired_manifest = base_manifest.model_copy(
            update={
                "signer": ManifestSigner(
                    key_id="mock:local-sim-retired-v1",
                    provider="mock",
                    mode="simulated",
                    algorithm="MOCK_HMAC_SHA256",
                )
            }
        )
        with self.assertRaises(KeyTrustError) as retired_exc:
            self.signer.sign(retired_manifest, self.registry)
        self.assertEqual(retired_exc.exception.code, "key_not_active")

        # Retired key CAN verify historical signatures signed before retirement
        retired_active_reg = TrustedKeyRegistry(
            (
                TrustedKey(
                    key_id="mock:local-sim-retired-v1",
                    provider="mock",
                    mode="simulated",
                    algorithm="MOCK_HMAC_SHA256",
                    status="active",
                    created_at=datetime(2026, 11, 1, 0, 0, tzinfo=UTC),
                ),
            )
        )
        historical_sig = self.signer.sign(
            retired_manifest,
            retired_active_reg,
            signed_at=datetime(2026, 11, 15, 0, 0, tzinfo=UTC),
        )
        retired_verify = verify_signed_evidence(
            manifest_raw=retired_manifest.model_dump_json(),
            signature_raw=historical_sig.model_dump_json(),
            artifacts=ARTIFACTS,
            registry=self.registry,  # where mock:local-sim-retired-v1 is retired
        )
        self.assertEqual(retired_verify.status, "verified_simulated")
        self.assertEqual(retired_verify.key_status, "retired")
        self.assertTrue(retired_verify.verified)
        self.assertFalse(retired_verify.verified_pqc)

        # Tenant-scoped key rejected for foreign tenant
        scoped_manifest = base_manifest.model_copy(
            update={
                "signer": ManifestSigner(
                    key_id="mock:tenant-scoped-v1",
                    provider="mock",
                    mode="simulated",
                    algorithm="MOCK_HMAC_SHA256",
                )
            }
        )
        with self.assertRaises(KeyTrustError) as scope_exc:
            self.signer.sign(scoped_manifest, self.registry)
        self.assertEqual(scope_exc.exception.code, "key_untrusted_scope")

        # Also verify foreign tenant rejection at verification time
        unscoped_for_signing = TrustedKeyRegistry(
            (
                TrustedKey(
                    key_id="mock:tenant-scoped-v1",
                    provider="mock",
                    mode="simulated",
                    algorithm="MOCK_HMAC_SHA256",
                    status="active",
                    created_at=datetime(2026, 12, 1, 0, 0, tzinfo=UTC),
                ),
            )
        )
        scoped_sig = self.signer.sign(scoped_manifest, unscoped_for_signing)
        scope_verify = verify_signed_evidence(
            manifest_raw=scoped_manifest.model_dump_json(),
            signature_raw=scoped_sig.model_dump_json(),
            artifacts=ARTIFACTS,
            registry=self.registry,
        )
        self.assertEqual(scope_verify.status, "untrusted_key")
        self.assertEqual(scope_verify.reason, "key_untrusted_scope")

    def test_simulated_signature_rejected_when_real_signature_is_required(self) -> None:
        result = verify_signed_evidence(
            manifest_raw=MANIFEST_RAW,
            signature_raw=SIGNATURE_RAW,
            artifacts=ARTIFACTS,
            registry=self.registry,
            require_real=True,
        )
        self.assertEqual(result.status, "simulated_rejected")
        self.assertEqual(result.reason, "simulated_not_allowed")
        self.assertFalse(result.verified)
        self.assertFalse(result.verified_pqc)

    def test_real_key_fails_closed_without_real_verifier_and_cannot_use_mock_signer(
        self,
    ) -> None:
        base_manifest = parse_manifest(MANIFEST_RAW)
        real_manifest = base_manifest.model_copy(
            update={
                "signer": ManifestSigner(
                    key_id="kms:eu-central-1:ml-dsa-65-v1",
                    provider="aws_kms",
                    mode="real",
                    algorithm="ML_DSA_65",
                )
            }
        )
        with self.assertRaises(KeyTrustError) as exc:
            self.signer.sign(real_manifest, self.registry)
        self.assertEqual(exc.exception.code, "key_provider_mismatch")

        real_canonical = canonical_manifest_bytes(real_manifest)
        real_sig = DetachedSignature(
            manifest_id=real_manifest.manifest_id,
            manifest_sha256=manifest_digest(real_manifest),
            manifest_bytes_length=len(real_canonical),
            key_id="kms:eu-central-1:ml-dsa-65-v1",
            provider="aws_kms",
            mode="real",
            algorithm="ML_DSA_65",
            signed_at=datetime(2026, 12, 11, 12, 5, 1, tzinfo=UTC),
            signature_b64=base64.b64encode(b"placeholder-not-verified-offline").decode(
                "ascii"
            ),
        )
        result = verify_signed_evidence(
            manifest_raw=real_manifest.model_dump_json(),
            signature_raw=real_sig.model_dump_json(),
            artifacts=ARTIFACTS,
            registry=self.registry,
            require_real=True,
        )
        self.assertEqual(result.status, "provider_unavailable")
        self.assertEqual(result.reason, "real_verifier_unavailable")
        self.assertFalse(result.verified)
        self.assertFalse(result.verified_pqc)

    def test_oversize_manifest_fails_closed_without_truncation(self) -> None:
        base_manifest = parse_manifest(MANIFEST_RAW)
        # 25 artifacts with long IDs exceed 4,096 UTF-8 bytes
        many_artifacts = tuple(
            ArtifactDescriptor(
                id=f"artifact-padding-identifier-number-{index:02d}-for-size-limit",
                kind="cbom",
                media_type="application/vnd.cyclonedx+json",
                size_bytes=128,
                sha256="sha256:" + f"{index:02x}" * 32,
            )
            for index in range(25)
        )
        oversized = base_manifest.model_copy(update={"artifacts": many_artifacts})
        with self.assertRaises(ManifestSizeError) as size_exc:
            canonical_manifest_bytes(oversized)
        self.assertGreater(size_exc.exception.actual_bytes, MAX_MANIFEST_BYTES)

        with self.assertRaises(ManifestSizeError):
            self.signer.sign(oversized, self.registry)

        result = verify_signed_evidence(
            manifest_raw=oversized.model_dump_json(),
            signature_raw=SIGNATURE_RAW,
            artifacts=ARTIFACTS,
            registry=self.registry,
        )
        self.assertEqual(result.status, "oversize_manifest")
        self.assertEqual(result.reason, "manifest_oversize")
        self.assertGreater(result.manifest_bytes_length or 0, MAX_MANIFEST_BYTES)
        self.assertFalse(result.verified)

    def test_contract_invariants_and_immutability(self) -> None:
        manifest = parse_manifest(MANIFEST_RAW)
        with self.assertRaisesRegex(ValidationError, "frozen"):
            manifest.snapshot_id = "sha256:" + "0" * 64

        # Reject provider/mode/algorithm mismatch
        with self.assertRaises(ValidationError):
            ManifestSigner(
                key_id="mock:local-sim-active-v1",
                provider="mock",
                mode="real",
                algorithm="MOCK_HMAC_SHA256",
            )
        with self.assertRaises(ValidationError):
            ManifestSigner(
                key_id="kms:eu-central-1:ml-dsa-65-v1",
                provider="aws_kms",
                mode="real",
                algorithm="MOCK_HMAC_SHA256",
            )
        # Reject duplicate artifact IDs
        dup_artifacts = json.loads(MANIFEST_RAW)
        dup_artifacts["artifacts"] = [
            dup_artifacts["artifacts"][0],
            dup_artifacts["artifacts"][0],
        ]
        with self.assertRaises(ValidationError):
            EvidenceManifest.model_validate_json(json.dumps(dup_artifacts))

        # Reject duplicate keys in trusted key registry JSON
        dup_keys = TRUSTED_KEYS_RAW.replace(
            b'"status": "active"',
            b'"status": "active", "status": "revoked"',
            1,
        )
        with self.assertRaisesRegex(ManifestError, "Duplicate JSON keys"):
            parse_trusted_keys(dup_keys)
