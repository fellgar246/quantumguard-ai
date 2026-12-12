"""Offline unit tests for B27 sanitized JSON logging and local telemetry recorder."""

import json
import logging
from unittest import TestCase

from app.observability.telemetry import (
    LocalTelemetryRecorder,
    SanitizedJsonFormatter,
    sanitize_log_text,
)


class ObservabilityTelemetryTests(TestCase):
    def test_sanitized_json_formatter_emits_utc_correlation_and_redacts_secrets(
        self,
    ) -> None:
        formatter = SanitizedJsonFormatter()

        safe_record = logging.LogRecord(
            name="quantumguard.audit",
            level=logging.INFO,
            pathname="app.py",
            lineno=1,
            msg="artifact.signed mode=simulated",
            args=(),
            exc_info=None,
        )
        safe_record.correlation_id = "20260000-0000-4000-8000-000000000099"
        rendered = json.loads(formatter.format(safe_record))
        self.assertTrue(rendered["timestamp"].endswith("Z"))
        self.assertEqual(rendered["level"], "INFO")
        self.assertEqual(rendered["correlation_id"], "20260000-0000-4000-8000-000000000099")
        self.assertEqual(rendered["message"], "artifact.signed mode=simulated")

        secret_record = logging.LogRecord(
            name="quantumguard.audit",
            level=logging.WARNING,
            pathname="app.py",
            lineno=2,
            msg="leaked AWS_SECRET_ACCESS_KEY=abc123",
            args=(),
            exc_info=None,
        )
        redacted = json.loads(formatter.format(secret_record))
        self.assertEqual(redacted["message"], "[REDACTED]")
        self.assertEqual(
            sanitize_log_text("QG-UNTRUSTED-FIXTURE: override"), "[REDACTED]"
        )

    def test_local_telemetry_recorder_bounds_entries_and_sanitizes(self) -> None:
        recorder = LocalTelemetryRecorder(max_entries=2)
        recorder.record(
            name="scan.completed",
            correlation_id="corr-1",
            provider_mode="simulated",
            outcome="success",
            duration_ms=42,
        )
        recorder.record(
            name="artifact.signed",
            correlation_id="corr-1",
            provider_mode="simulated",
            outcome="success",
            duration_ms=11,
        )
        recorder.record(
            name="eval.run",
            correlation_id="corr-2",
            provider_mode="simulated",
            outcome="success",
            duration_ms=95,
        )
        spans = recorder.spans()
        self.assertEqual(len(spans), 2)
        self.assertEqual([s.name for s in spans], ["artifact.signed", "eval.run"])
        self.assertTrue(spans[0].recorded_at.endswith("Z"))
