"""Sanitized JSON logging and local OTel-compatible span/metric recorder."""

import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SENSITIVE_MARKERS = (
    "qg-untrusted-fixture",
    "private_key",
    "secret_key",
    "aws_secret_access_key",
    "authorization:",
    "cookie:",
    "-----begin",
)


def sanitize_log_text(value: str) -> str:
    cleaned = _CONTROL.sub(" ", value).strip()[:512]
    lowered = cleaned.lower()
    if any(marker in lowered for marker in _SENSITIVE_MARKERS):
        return "[REDACTED]"
    return cleaned


class SanitizedJsonFormatter(logging.Formatter):
    """Emit structured UTC JSON logs with correlation IDs and secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC)
            .isoformat()
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": sanitize_log_text(record.getMessage()),
        }
        correlation_id = getattr(record, "correlation_id", None)
        if isinstance(correlation_id, str) and correlation_id:
            payload["correlation_id"] = sanitize_log_text(correlation_id)
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class RecordedSpan:
    name: str
    correlation_id: str
    provider_mode: str
    outcome: str
    duration_ms: int
    recorded_at: str


class LocalTelemetryRecorder:
    """In-memory local span recorder for offline observability verification."""

    def __init__(self, max_entries: int = 256) -> None:
        self._max_entries = max_entries
        self._spans: list[RecordedSpan] = []

    def record(
        self,
        *,
        name: str,
        correlation_id: str,
        provider_mode: str,
        outcome: str,
        duration_ms: int,
    ) -> RecordedSpan:
        span = RecordedSpan(
            name=sanitize_log_text(name),
            correlation_id=sanitize_log_text(correlation_id),
            provider_mode=sanitize_log_text(provider_mode),
            outcome=sanitize_log_text(outcome),
            duration_ms=max(0, duration_ms),
            recorded_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        )
        self._spans.append(span)
        if len(self._spans) > self._max_entries:
            self._spans = self._spans[-self._max_entries :]
        return span

    def spans(self) -> tuple[RecordedSpan, ...]:
        return tuple(self._spans)
