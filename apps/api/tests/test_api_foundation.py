from datetime import datetime, timedelta
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.contracts import CORRELATION_HEADER, CursorQuery
from app.database import Database
from app.main import create_app
from app.problems import PROBLEM_MEDIA_TYPE
from app.settings import Settings


class SettingsTests(TestCase):
    def test_invalid_setting_reports_keys_without_input_values(self) -> None:
        with self.assertRaises(ValueError) as failure:
            Settings.from_env(
                {"QG_DB_INTERNAL_PORT": "sensitive-port-input", "QG_DB_PASSWORD": ""}
            )
        self.assertEqual(
            str(failure.exception),
            "Invalid database settings: QG_DB_INTERNAL_PORT, QG_DB_PASSWORD.",
        )

    def test_database_url_uses_structured_credentials(self) -> None:
        password = "synthetic:@/password"
        url = Settings.from_env({"QG_DB_PASSWORD": password}).database_url()
        self.assertEqual(url.password, password)
        self.assertNotIn(password, str(url))

    def test_cursors_are_opaque_and_page_size_is_bounded(self) -> None:
        self.assertEqual(CursorQuery().limit, 25)
        query = CursorQuery(cursor="opaque-cursor", limit=100)
        self.assertEqual(query.cursor, "opaque-cursor")
        for limit in (0, 101):
            with self.subTest(limit=limit), self.assertRaises(ValidationError):
                CursorQuery(limit=limit)


class HealthContractTests(TestCase):
    def test_liveness_is_independent_of_database_and_readiness_recovers(self) -> None:
        with (
            patch.object(
                Database, "is_ready", side_effect=[True, False, True]
            ) as check,
            TestClient(create_app(Settings.from_env({}))) as client,
        ):
            self.assertEqual(client.get("/health/live").json(), {"status": "live"})
            self.assertEqual(check.call_count, 0)
            self.assertEqual(client.get("/health/ready").json(), {"status": "ready"})
            with self.assertLogs("quantumguard.health", level="WARNING") as logs:
                unavailable = client.get(
                    "/health/ready", headers={CORRELATION_HEADER: "untrusted-input"}
                )
            self.assertEqual(unavailable.status_code, 503)
            problem = unavailable.json()
            self.assertEqual(unavailable.headers["content-type"], PROBLEM_MEDIA_TYPE)
            self.assertEqual(problem["code"], "database_unavailable")
            self.assertEqual(problem["status"], 503)
            self.assertEqual(
                problem["correlation_id"], unavailable.headers[CORRELATION_HEADER]
            )
            self.assertEqual(UUID(problem["correlation_id"]).version, 4)
            self.assertEqual(
                datetime.fromisoformat(problem["timestamp"]).utcoffset(), timedelta()
            )
            self.assertIn(problem["correlation_id"], logs.output[0])
            self.assertNotIn("untrusted-input", unavailable.text + logs.output[0])
            self.assertEqual(client.get("/health/live").status_code, 200)
            self.assertEqual(client.get("/health/ready").status_code, 200)

    def test_openapi_and_http_errors_expose_only_the_public_contract(self) -> None:
        with TestClient(create_app(Settings.from_env({}))) as client:
            schema = client.get("/api/v1/openapi.json").json()
            self.assertIn("/health/live", schema["paths"])
            self.assertIn("/api/v1/auth/me", schema["paths"])
            unavailable = schema["paths"]["/health/ready"]["get"]["responses"]["503"]
            fields = unavailable["content"][PROBLEM_MEDIA_TYPE]["schema"]["required"]
            self.assertEqual(
                set(fields),
                {
                    "type",
                    "title",
                    "status",
                    "detail",
                    "code",
                    "correlation_id",
                    "timestamp",
                },
            )
            self.assertEqual(client.get("/docs").status_code, 404)
            response = client.post("/health/live")
            self.assertEqual(response.status_code, 405)
            self.assertEqual(response.headers["allow"], "GET")
            self.assertEqual(response.headers["content-type"], PROBLEM_MEDIA_TYPE)

    def test_unexpected_errors_and_validation_do_not_emit_input_values(self) -> None:
        app = create_app(Settings.from_env({}))

        @app.get("/api/v1/test-error")
        def test_error(count: int) -> None:
            raise RuntimeError(f"synthetic-private-failure {count}")

        with TestClient(app) as client:
            invalid = client.get(
                "/api/v1/test-error", params={"count": "synthetic-private-input"}
            )
            self.assertEqual(invalid.status_code, 422)
            self.assertEqual(invalid.json()["code"], "validation_error")
            self.assertNotIn("synthetic-private-input", invalid.text)
            with self.assertLogs("quantumguard.api", level="ERROR") as logs:
                failed = client.get("/api/v1/test-error", params={"count": 1})
            self.assertEqual(failed.status_code, 500)
            self.assertEqual(failed.json()["code"], "internal_error")
            self.assertNotIn("synthetic-private-failure", failed.text + logs.output[0])
