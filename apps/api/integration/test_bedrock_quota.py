"""Verify the Bedrock transport gate and usage with PostgreSQL and local replies."""

import json
from pathlib import Path
from typing import Annotated, Any
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError, ReadTimeoutError  # type: ignore[import-untyped]
from fastapi import Body, FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.integrations.bedrock import invoke_bedrock
from app.integrations.bedrock_config import BedrockSettings
from app.integrations.provider_contract import ProviderRequest
from app.integrations.quota import QuotaLimits, configure_quota
from integration.test_scan_jobs import ScanPersistenceTestCase

FIXTURES = Path(__file__).parents[1] / "tests" / "fixtures" / "provider"
PATH = "/api/v1/test-bedrock"
CONFIG = BedrockSettings(
    region="us-east-1",
    model_id="fixture.structured-model-v1:0",
    input_token_bound=8192,
    input_microusd_per_mtok=2_000_000,
    output_microusd_per_mtok=5_000_000,
)
PRICE = 26384


def local_tool(
    request: Request, body: Annotated[dict[str, object], Body()]
) -> JSONResponse:
    invocation = ProviderRequest.model_validate_json(json.dumps(body))
    return JSONResponse(invoke_bedrock(request, invocation).model_dump(mode="json"))


class BedrockQuotaTests(ScanPersistenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.fixture = json.loads(
            (FIXTURES / "bedrock.v1.json").read_text(encoding="utf-8")
        )
        self.request_data = json.loads(
            (FIXTURES / "scenarios.v1.json").read_text(encoding="utf-8")
        )["request"]
        self.client, self.headers = self.signed_in(
            organization_id=self.alpha.organization_id
        )
        app = self.client.app
        assert isinstance(app, FastAPI)
        self.app = app
        self.app.post(PATH, include_in_schema=False)(local_tool)

    def configure_flags(self, aws: bool, bedrock: bool) -> None:
        self.app.state.settings = self.runtime_settings.model_copy(
            update={
                "aws_enabled": aws,
                "bedrock_enabled": bedrock,
                "bedrock": CONFIG,
            }
        )

    def policies(
        self, *, global_cost: int = PRICE, workspace_cost: int = PRICE
    ) -> None:
        configure_quota(
            self.owner,
            None,
            QuotaLimits(
                daily_calls=10,
                daily_tokens=100_000,
                monthly_cost_microusd=global_cost,
            ),
        )
        configure_quota(
            self.owner,
            self.alpha.organization_id,
            QuotaLimits(
                daily_calls=10,
                daily_tokens=100_000,
                monthly_cost_microusd=workspace_cost,
            ),
        )

    def invoke(self, data: dict[str, object] | None = None) -> dict[str, Any]:
        response = self.client.post(
            PATH, headers=self.headers, json=data or self.request_data
        )
        self.assertEqual(response.status_code, 200, response.text)
        outcome: dict[str, Any] = response.json()
        return outcome

    def ledger(self) -> list[dict[str, Any]]:
        with self.owner.transaction() as session:
            return [
                dict(record)
                for record in session.execute(
                    text("""
                SELECT request_id, reserved_input_tokens, reserved_output_tokens,
                       reserved_cost_microusd, usage_kind, input_tokens, output_tokens,
                       estimated_cost_microusd
                FROM quantumguard.provider_invocations ORDER BY reserved_at
            """)
                ).mappings()
            ]

    def test_flags_exhausted_quotas_and_missing_ledger_prevent_client_creation(
        self,
    ) -> None:
        with patch("app.integrations.bedrock._new_client") as create:
            for aws, bedrock in ((False, False), (False, True), (True, False)):
                with self.subTest(aws=aws, bedrock=bedrock):
                    self.configure_flags(aws, bedrock)
                    outcome = self.invoke()
                    self.assertEqual(
                        (outcome["code"], outcome["usage"]["kind"]),
                        ("unavailable", "not_invoked"),
                    )
            self.configure_flags(True, True)
            self.assertEqual(self.invoke()["code"], "quota_unavailable")
            self.policies(global_cost=PRICE - 1)
            self.assertEqual(self.invoke()["code"], "quota_exhausted")
            self.policies(workspace_cost=PRICE - 1)
            self.assertEqual(self.invoke()["code"], "quota_exhausted")
            self.policies()
            no_evidence = self.invoke(self.request_data | {"evidence": []})
            self.assertEqual(
                (
                    no_evidence["status"],
                    no_evidence["reason"],
                    no_evidence["usage"]["kind"],
                ),
                ("refused", "insufficient_evidence", "not_invoked"),
            )
            create.assert_not_called()
        self.assertEqual(self.ledger(), [])

    def test_committed_reservation_precedes_client_and_reconciles_reported_usage(
        self,
    ) -> None:
        self.configure_flags(True, True)
        self.policies()
        client = Mock()
        client.converse.return_value = self.fixture["success"]

        def inspect_reservation(region: str) -> Mock:
            self.assertEqual(region, CONFIG.region)
            (reserved,) = self.ledger()
            self.assertEqual(
                (
                    reserved["reserved_input_tokens"],
                    reserved["reserved_output_tokens"],
                    reserved["reserved_cost_microusd"],
                    reserved["usage_kind"],
                ),
                (8192, 2000, PRICE, None),
            )
            return client

        with patch(
            "app.integrations.bedrock._new_client", side_effect=inspect_reservation
        ) as create:
            outcome = self.invoke()
            self.assertEqual(outcome["status"], "success")
            self.assertEqual(outcome["usage"]["estimated_cost_microusd"], 100)
            self.assertEqual(self.invoke()["code"], "quota_unavailable")
            create.assert_called_once()
            client.converse.assert_called_once()
            client.close.assert_called_once()
        (settled,) = self.ledger()
        self.assertEqual(
            (
                settled["usage_kind"],
                settled["input_tokens"],
                settled["output_tokens"],
                settled["estimated_cost_microusd"],
            ),
            ("reported", 25, 10, 100),
        )

    def test_throttle_and_timeout_keep_reservations_without_retrying(self) -> None:
        self.configure_flags(True, True)
        self.policies(global_cost=PRICE * 2, workspace_cost=PRICE * 2)
        client = Mock()
        client.converse.side_effect = [
            ClientError(
                {
                    "Error": {
                        "Code": "ThrottlingException",
                        "Message": "Private fixture throttle",
                    }
                },
                "Converse",
            ),
            ReadTimeoutError(endpoint_url="https://endpoint.invalid"),
        ]
        with patch(
            "app.integrations.bedrock._new_client", return_value=client
        ) as create:
            throttled = self.invoke()
            self.assertEqual(
                (throttled["code"], throttled["usage"]["kind"]),
                ("throttled", "unknown"),
            )
            timeout = self.invoke(
                self.request_data
                | {"request_id": "2ee218ed-272a-41df-af06-75c8adba3a12"}
            )
            self.assertEqual(
                (timeout["code"], timeout["usage"]["kind"]), ("timeout", "unknown")
            )
            exhausted = self.invoke(
                self.request_data
                | {"request_id": "2ee218ed-272a-41df-af06-75c8adba3a13"}
            )
            self.assertEqual(exhausted["code"], "quota_exhausted")
            self.assertEqual(create.call_count, 2)
            self.assertEqual(client.converse.call_count, 2)
        self.assertEqual(
            [row["usage_kind"] for row in self.ledger()], ["unknown", "unknown"]
        )
