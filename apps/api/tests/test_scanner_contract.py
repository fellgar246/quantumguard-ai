import json
from unittest import TestCase

from pydantic import ValidationError

from app.scanner_contract import (
    FORMAT_NAMES,
    ScannerReport,
    ScannerReportV11,
    ScannerReportV12,
    ScannerReportV13,
    report_reader,
)

SYNTHETIC_DIGEST = "sha256:" + "b" * 64


def sample_report(version: str) -> dict[str, object]:
    report: dict[str, object] = {
        "schema_version": version,
        "scanner_version": "0.1.0",
        "snapshot_id": SYNTHETIC_DIGEST,
        "config_hash": SYNTHETIC_DIGEST,
        "started_at": "2026-12-04T00:00:00Z",
        "duration_ms": 1,
        "status": "completed",
        "coverage": {
            "files_eligible": 1, "files_analyzed": 1, "files_skipped": 0,
            "bytes_read": 31, "traversal_complete": True,
        },
        "evidence": [
            {
                "asset_type": "algorithm", "algorithm_id": "sha-256", "key_size_bits": None,
                "operation": "unknown", "purpose": "unknown", "language": "go",
                "path": "source/" + "a" * 64 + ".go", "line_start": 2, "line_end": 2,
                "detection_method": "ast", "usage_level": "imported", "confidence": "high",
                "rule_id": "DISC-GO-IMPORT-001", "evidence_hash": SYNTHETIC_DIGEST,
                **({"asset_id": SYNTHETIC_DIGEST} if version in {"1.1", "1.2", "1.3"} else {}),
            }
        ],
        "warnings": [],
    }
    if version in {"1.1", "1.2", "1.3"}:
        report.update(scanner_version="0.2.0", registry_version="1.0.0", registry_digest=SYNTHETIC_DIGEST)
    if version in {"1.2", "1.3"}:
        report["scanner_version"] = "0.3.0" if version == "1.2" else "0.4.0"
        formats = ("go", "python", "other") if version == "1.2" else FORMAT_NAMES
        report["language_coverage"] = [
            {
                "language": language,
                "files_eligible": int(language == "go"),
                "files_analyzed": int(language == "go"),
                "files_skipped": 0,
                "parse_errors": 0,
                "parser_failures": 0,
                "unsupported_files": 0,
                **({"limited_files": 0} if version == "1.3" else {}),
            }
            for language in formats
        ]
    return report


class ScannerContractTests(TestCase):
    def test_reader_preserves_prior_reports_and_reads_registry_provenance(self) -> None:
        previous = report_reader.validate_json(json.dumps(sample_report("1.0")))
        self.assertIsInstance(previous, ScannerReport)
        self.assertEqual(previous.schema_version, "1.0")
        current = report_reader.validate_json(json.dumps(sample_report("1.1")))
        self.assertIsInstance(current, ScannerReportV11)
        if isinstance(current, ScannerReportV11):
            self.assertEqual(current.registry_version, "1.0.0")
            self.assertEqual(current.evidence[0].asset_id, SYNTHETIC_DIGEST)

    def test_v12_requires_reconciled_language_coverage(self) -> None:
        data = sample_report("1.2")
        current = report_reader.validate_json(json.dumps(data))
        self.assertIsInstance(current, ScannerReportV12)
        if isinstance(current, ScannerReportV12):
            self.assertEqual(current.language_coverage[0].files_analyzed, 1)
        data["coverage"] = {
            "files_eligible": 2, "files_analyzed": 2, "files_skipped": 0,
            "bytes_read": 62, "traversal_complete": True,
        }
        with self.assertRaises(ValidationError):
            report_reader.validate_json(json.dumps(data))

    def test_reader_rejects_unknown_version_and_missing_registry_provenance(self) -> None:
        current = sample_report("1.1")
        del current["registry_digest"]
        with self.assertRaises(ValidationError):
            report_reader.validate_json(json.dumps(current))
        with self.assertRaises(ValidationError):
            report_reader.validate_json(json.dumps(sample_report("2.0")))

    def test_v13_requires_the_payload_for_each_evidence_type(self) -> None:
        report = sample_report("1.3")
        self.assertIsInstance(report_reader.validate_json(json.dumps(report)), ScannerReportV13)
        record = {
            "asset_type": "library", "library_id": "npm:@noble/hashes", "key_size_bits": None,
            "operation": "unknown", "purpose": "unknown", "language": "javascript",
            "path": "source/" + "a" * 64 + ".npm", "line_start": 1, "line_end": 1,
            "detection_method": "manifest", "usage_level": "declared_dependency", "confidence": "high",
            "rule_id": "DISC-NPM-MANIFEST-001", "evidence_hash": SYNTHETIC_DIGEST, "asset_id": SYNTHETIC_DIGEST,
        }
        report["evidence"] = [record]
        self.assertIsInstance(report_reader.validate_json(json.dumps(report)), ScannerReportV13)
        for extra in ({"algorithm_id": "sha-256"}, {"usage_level": "observed_call"}):
            report["evidence"] = [{**record, **extra}]
            with self.assertRaises(ValidationError):
                report_reader.validate_json(json.dumps(report))

    def test_v13_requires_supported_warning_counts_to_reconcile(self) -> None:
        report = sample_report("1.3")
        decoded = ScannerReportV13.model_validate_json(json.dumps(report))
        decoded.language_coverage[0].limited_files = 1
        self.assertEqual(decoded.language_coverage[0].language, "go")
        with self.assertRaises(ValidationError):
            report_reader.validate_json(decoded.model_dump_json())
