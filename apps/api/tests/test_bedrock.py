"""Verify Converse request and response shapes with a real SDK client and local fixtures."""

import json
from pathlib import Path
from typing import Any
from unittest import TestCase
from unittest.mock import Mock, patch

from botocore.awsrequest import AWSResponse  # type: ignore[import-untyped]
from botocore.exceptions import ReadTimeoutError  # type: ignore[import-untyped]
from botocore.session import get_session  # type: ignore[import-untyped]
from botocore.stub import ANY, Stubber  # type: ignore[import-untyped]
from jsonschema import Draft202012Validator

from app.integrations.bedrock import _BedrockProvider, _new_client, _parameters
from app.integrations.bedrock_config import BedrockSettings
from app.integrations.provider_contract import ProviderRequest
from app.settings import Settings

FIXTURES = Path(__file__).parent / "fixtures" / "provider"
CLOUD_ENV = {
    "APP_ENV": "cloud-dev",
    "AWS_ENABLED": "true",
    "BEDROCK_ENABLED": "true",
    "AWS_REGION": "us-east-1",
    "BEDROCK_MODEL_ID": "fixture.structured-model-v1:0",
    "BEDROCK_INPUT_TOKEN_BOUND": "8192",
    "BEDROCK_INPUT_MICROUSD_PER_MTOK": "2000000",
    "BEDROCK_OUTPUT_MICROUSD_PER_MTOK": "5000000",
}


class BedrockTests(TestCase):
    def setUp(self) -> None:
        self.fixture = json.loads(
            (FIXTURES / "bedrock.v1.json").read_text(encoding="utf-8")
        )
        scenario = json.loads(
            (FIXTURES / "scenarios.v1.json").read_text(encoding="utf-8")
        )
        self.request = ProviderRequest.model_validate_json(
            json.dumps(scenario["request"])
        )
        config = Settings.from_env(CLOUD_ENV).bedrock
        assert config is not None
        self.config = config
        self.adapter = _BedrockProvider(config, _parameters(config, self.request))

    def local_client(self) -> Any:
        session = get_session()
        session.set_credentials(
            "local-inactive-key", "local-inactive-secret", "local-inactive-token"
        )
        with (
            patch("app.integrations.bedrock.get_session", return_value=session),
            patch.dict(
                "os.environ",
                {"AWS_ENDPOINT_URL_BEDROCK_RUNTIME": "http://override.invalid"},
            ),
        ):
            client = _new_client(self.config.region)
        self.addCleanup(client.close)
        return client

    def test_configuration_keeps_both_flags_and_explicit_rate_requirements(
        self,
    ) -> None:
        self.assertIsNone(Settings.from_env({}).bedrock)
        for aws, bedrock in (("false", "false"), ("true", "false"), ("false", "true")):
            with self.subTest(aws=aws, bedrock=bedrock):
                self.assertIsNone(
                    Settings.from_env(
                        CLOUD_ENV
                        | {
                            "AWS_ENABLED": aws,
                            "BEDROCK_ENABLED": bedrock,
                        }
                    ).bedrock
                )
        self.assertEqual(self.config.model_id, CLOUD_ENV["BEDROCK_MODEL_ID"])
        self.assertEqual(self.config.estimate(2000).cost_microusd, 26384)
        for change in (
            {"APP_ENV": "local"},
            {"KMS_ENABLED": "true"},
            {"AWS_ENABLED": "yes"},
            {"BEDROCK_MODEL_ID": "https://invalid.example?value=operator-marker"},
            {"BEDROCK_INPUT_MICROUSD_PER_MTOK": "operator-marker"},
            {"BEDROCK_OUTPUT_MICROUSD_PER_MTOK": "0"},
            {"AWS_REGION": ""},
        ):
            with (
                self.subTest(keys=tuple(change)),
                self.assertRaises(ValueError) as error,
            ):
                Settings.from_env(CLOUD_ENV | change)
            self.assertNotIn("operator-marker", str(error.exception))
        self.assertEqual(BedrockSettings.from_env(CLOUD_ENV).estimate_cost(25, 10), 100)

    def test_native_schema_and_request_only_use_configured_model_and_reference_metadata(
        self,
    ) -> None:
        params = self.adapter.parameters
        self.assertEqual(params["modelId"], CLOUD_ENV["BEDROCK_MODEL_ID"])
        self.assertEqual(
            params["inferenceConfig"], {"maxTokens": self.request.max_output_tokens}
        )
        self.assertNotIn("toolConfig", params)
        raw = json.dumps(params)
        self.assertNotIn(str(self.request.request_id), raw)
        self.assertNotIn(self.request.evidence[0].canonical_url, raw)
        output = params["outputConfig"]
        assert isinstance(output, dict)
        text_format = output["textFormat"]
        self.assertEqual(text_format["type"], "json_schema")
        schema = json.loads(text_format["structure"]["jsonSchema"]["schema"])
        Draft202012Validator.check_schema(schema)
        content = self.fixture["success"]["output"]["message"]["content"][0]["text"]
        Draft202012Validator(schema).validate(json.loads(content))

    def test_botocore_replays_structured_responses_without_transport(self) -> None:
        client = self.local_client()
        with patch("app.integrations.bedrock._new_client", return_value=client):
            for case in self.fixture["responses"]:
                with self.subTest(case=case["id"]), Stubber(client) as stubber:
                    response = self.fixture["success"] | case["response"]
                    stubber.add_response(
                        "converse",
                        response,
                        {
                            "modelId": self.config.model_id,
                            "system": ANY,
                            "messages": ANY,
                            "inferenceConfig": {
                                "maxTokens": self.request.max_output_tokens
                            },
                            "outputConfig": self.adapter.parameters["outputConfig"],
                        },
                    )
                    outcome = self.adapter.invoke(self.request)
                    serialized = outcome.model_dump(mode="json")
                    for field, value in case["expected"].items():
                        self.assertEqual(serialized[field], value)
                    if case["id"] == "broken-accounting":
                        self.assertEqual(serialized["usage"], {"kind": "unknown"})
                    else:
                        self.assertEqual(serialized["usage"]["kind"], "reported")
                        self.assertEqual(serialized["usage"]["total_tokens"], 35)
                        self.assertEqual(
                            serialized["usage"]["estimated_cost_microusd"],
                            None if case["id"] == "cache-pricing" else 100,
                        )
                    self.assertNotIn("Private fixture", outcome.model_dump_json())
                    stubber.assert_no_pending_responses()

    def test_botocore_replays_service_timeouts_and_throttling(self) -> None:
        client = self.local_client()
        with patch("app.integrations.bedrock._new_client", return_value=client):
            for case in self.fixture["errors"]:
                with self.subTest(case=case["id"]), Stubber(client) as stubber:
                    stubber.add_client_error(
                        "converse",
                        service_error_code=case["code"],
                        http_status_code=case["status"],
                        service_message="Private fixture transport message",
                    )
                    outcome = self.adapter.invoke(self.request)
                    assert outcome.status == "error"
                    self.assertEqual(outcome.code, case["expected"])
                    self.assertEqual(outcome.usage.kind, "unknown")
                    self.assertNotIn("Private fixture", outcome.model_dump_json())
                    stubber.assert_no_pending_responses()

    def test_sdk_ignores_endpoint_overrides_and_does_not_retry_a_read_timeout(
        self,
    ) -> None:
        client = self.local_client()
        self.assertEqual(
            client.meta.endpoint_url, "https://bedrock-runtime.us-east-1.amazonaws.com"
        )
        config = client.meta.config
        self.assertEqual(config.retries["total_max_attempts"], 1)
        self.assertEqual(config.connect_timeout, 3)
        self.assertEqual(config.read_timeout, 120)
        with (
            patch("app.integrations.bedrock._new_client", return_value=client),
            patch.object(
                client._endpoint.http_session,
                "send",
                side_effect=ReadTimeoutError(endpoint_url="https://endpoint.invalid"),
            ) as send,
        ):
            outcome = self.adapter.invoke(self.request)
        assert outcome.status == "error"
        self.assertEqual(outcome.code, "timeout")
        self.assertEqual(outcome.usage.kind, "unknown")
        send.assert_called_once()

    def test_sdk_makes_one_attempt_for_a_locally_simulated_http_throttle(self) -> None:
        client = self.local_client()
        body = Mock()
        body.stream.return_value = iter([b'{"message": "Private fixture throttle"}'])
        response = AWSResponse(
            client.meta.endpoint_url,
            429,
            {
                "content-type": "application/json",
                "x-amzn-errortype": "ThrottlingException",
            },
            body,
        )
        with (
            patch("app.integrations.bedrock._new_client", return_value=client),
            patch.object(
                client._endpoint.http_session, "send", return_value=response
            ) as send,
        ):
            outcome = self.adapter.invoke(self.request)
        assert outcome.status == "error"
        self.assertEqual(outcome.code, "throttled")
        self.assertEqual(outcome.usage.kind, "unknown")
        self.assertNotIn("Private fixture", outcome.model_dump_json())
        send.assert_called_once()
