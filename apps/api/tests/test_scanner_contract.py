import json
from unittest import TestCase

from pydantic import ValidationError

from app.scanner_contract import (
    ScannerReport,
    ScannerReportV11,
    ScannerReportV12,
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
                **({"asset_id": SYNTHETIC_DIGEST} if version in {"1.1", "1.2"} else {}),
            }
        ],
        "warnings": [],
    }
    if version in {"1.1", "1.2"}:
        report.update(scanner_version="0.2.0", registry_version="1.0.0", registry_digest=SYNTHETIC_DIGEST)
    if version == "1.2":
        report["scanner_version"] = "0.3.0"
        report["language_coverage"] = [
            {
                "language": language,
                "files_eligible": count,
                "files_analyzed": count,
                "files_skipped": 0,
                "parse_errors": 0,
                "parser_failures": 0,
                "unsupported_files": 0,
            }
            for language, count in (("go", 1), ("python", 0), ("other", 0))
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
