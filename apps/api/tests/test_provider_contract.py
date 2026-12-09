"""Exercise the B19 boundary with deterministic local provider responses."""

import json
import os
from collections.abc import Mapping
from math import ceil
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.integrations.mock_provider import MOCK_IDENTITY, MockProvider
from app.integrations.provider_contract import (
    MAX_PROVIDER_REPLY_BYTES,
    MeteredUsage,
    Provider,
    ProviderIdentity,
    ProviderRequest,
    provider_schema,
    validate_outcome,
)
from app.knowledge.ingest import ingest_snapshot
from app.knowledge.manifest import load_manifest

FIXTURE = Path(__file__).parent / "fixtures" / "provider" / "scenarios.v1.json"
PRIVATE_MARKER = "Local fixture private detail"


class ProviderContractTests(TestCase):
    def setUp(self) -> None:
        self.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.request = ProviderRequest.model_validate_json(
            json.dumps(self.fixture["request"])
        )

    def envelope(self, reply: Mapping[str, object]) -> bytes:
        return json.dumps(
            {
                "schema_version": "1.0",
                "request_id": str(self.request.request_id),
                "provider": MOCK_IDENTITY.model_dump(mode="json"),
                **reply,
            }
        ).encode("utf-8")

    def test_mock_success_is_deterministic_and_accounts_for_usage_offline(self) -> None:
        provider: Provider = MockProvider()
        with patch.dict(os.environ, {}, clear=True):
            outcome = provider.invoke(self.request)
            self.assertEqual(outcome, provider.invoke(self.request))
        self.assertEqual(outcome.status, "success")
        assert outcome.status == "success"
        self.assertEqual(outcome.request_id, self.request.request_id)
        self.assertEqual(outcome.provider, MOCK_IDENTITY)
        (recommendation,) = outcome.output.recommendations
        (evidence,) = self.request.evidence
        knowledge_fixtures = FIXTURE.parents[1] / "knowledge"
        manifest = load_manifest(knowledge_fixtures / "sources.v1.0.0.json")
        (chunk,) = ingest_snapshot(
            manifest,
            evidence.source_id,
            evidence.source_version,
            knowledge_fixtures / "transition-note-v2.txt",
        )["chunks"]
        self.assertEqual(recommendation.citation_ids, (chunk["id"],))
        self.assertEqual(evidence.text_sha256, chunk["text_sha256"])
        self.assertEqual(recommendation.finding_ids, self.request.finding_ids)
        input_tokens = ceil(len(self.request.model_dump_json().encode("utf-8")) / 4)
        output_tokens = ceil(len(outcome.output.model_dump_json().encode("utf-8")) / 4)
        self.assertEqual(
            outcome.usage,
            MeteredUsage(
                kind="simulated",
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                total_tokens=input_tokens + output_tokens,
                estimated_cost_microusd=0,
            ),
        )
        self.assertNotIn(outcome.output.summary, repr(outcome))

        for schema, value in (
            (provider_schema("request"), self.request.model_dump(mode="json")),
            (provider_schema("outcome"), outcome.model_dump(mode="json")),
        ):
            Draft202012Validator.check_schema(schema)
            Draft202012Validator(schema).validate(value)

    def test_empty_evidence_is_an_explicit_refusal(self) -> None:
        request = self.request.model_copy(update={"evidence": ()})
        outcome = MockProvider().invoke(request)
        assert outcome.status == "refused"
        self.assertEqual(outcome.reason, "insufficient_evidence")
        self.assertEqual(outcome.usage.kind, "simulated")
        assert isinstance(outcome.usage, MeteredUsage)
        self.assertGreater(outcome.usage.input_tokens, 0)
        self.assertEqual(outcome.usage.output_tokens, 0)

    def test_refusal_errors_and_usage_are_replayed_from_local_fixtures(self) -> None:
        validator = Draft202012Validator(provider_schema("outcome"))
        for case in self.fixture["cases"]:
            with self.subTest(case=case["id"]):
                outcome = MockProvider(self.envelope(case["reply"])).invoke(
                    self.request
                )
                recorded = outcome.model_dump(mode="json")
                self.assertEqual(recorded["status"], case["expected"]["status"])
                self.assertEqual(
                    recorded["usage"]["kind"], case["expected"]["usage_kind"]
                )
                for field in ("reason", "code"):
                    self.assertEqual(recorded.get(field), case["expected"].get(field))
                if recorded["usage"]["kind"] == "simulated":
                    self.assertEqual(recorded["usage"], case["reply"]["usage"])
                else:
                    self.assertEqual(set(recorded["usage"]), {"kind"})
                self.assertNotIn("output", recorded)
                self.assertNotIn(PRIVATE_MARKER, outcome.model_dump_json())
                validator.validate(recorded)

    def test_request_limits_and_context_are_validated(self) -> None:
        request = self.fixture["request"]
        invalid: tuple[dict[str, object], ...] = (
            {"max_output_tokens": 0},
            {"max_output_tokens": "2000"},
            {"max_output_tokens": 2001},
            {"evidence": request["evidence"] * 2},
            {"evidence": request["evidence"] * 21},
            {"finding_ids": request["finding_ids"] * 2},
            {"finding_ids": request["finding_ids"] * 33},
            {"finding_ids": ["not-a-uuid"]},
            {"prompt": PRIVATE_MARKER},
            {"provider": "bedrock"},
            {"schema_version": "2.0"},
        )
        for change in invalid:
            with (
                self.subTest(fields=tuple(change)),
                self.assertRaises(ValidationError) as error,
            ):
                ProviderRequest.model_validate_json(json.dumps(request | change))
            self.assertNotIn(PRIVATE_MARKER, str(error.exception))

    def test_foreign_references_and_output_limits_preserve_metered_usage(self) -> None:
        success = MockProvider().invoke(self.request)
        assert success.status == "success"
        raw: dict[str, object] = success.model_dump(mode="json")
        for changes in (
            {"citation_ids": ["sha256:" + "f" * 64]},
            {"finding_ids": ["00000000-0000-4000-8000-000000000001"]},
        ):
            with self.subTest(fields=tuple(changes)):
                step = (
                    success.output.recommendations[0].model_dump(mode="json") | changes
                )
                output = success.output.model_dump(mode="json") | {
                    "recommendations": [step]
                }
                outcome = MockProvider(self.envelope(raw | {"output": output})).invoke(
                    self.request
                )
                assert outcome.status == "error"
                self.assertEqual(outcome.code, "invalid_response")
                self.assertEqual(outcome.usage, success.usage)

        limited = MockProvider().invoke(
            self.request.model_copy(update={"max_output_tokens": 1})
        )
        assert limited.status == "error"
        self.assertEqual(limited.code, "output_limit")
        self.assertIsInstance(limited.usage, MeteredUsage)

    def test_untrusted_envelopes_return_unknown_usage_and_safe_errors(self) -> None:
        timeout = {"status": "error", "code": "timeout", "usage": {"kind": "unknown"}}
        for raw in (
            b"not json",
            b"null",
            b"\xff",
            b" " * (MAX_PROVIDER_REPLY_BYTES + 1),
            self.envelope(
                timeout | {"request_id": "00000000-0000-4000-8000-000000000001"}
            ),
            self.envelope(
                timeout | {"provider": {"name": "mock", "model_id": "unknown"}}
            ),
            self.envelope(
                timeout
                | {
                    "usage": {
                        "kind": "reported",
                        "input_tokens": 1,
                        "output_tokens": 2,
                        "total_tokens": 3,
                        "estimated_cost_microusd": None,
                    }
                }
            ),
            self.envelope(timeout).replace(
                b'"timeout"', b'"timeout", "code": "throttled"'
            ),
        ):
            with self.subTest(size=len(raw)):
                outcome = MockProvider(raw).invoke(self.request)
                assert outcome.status == "error"
                self.assertEqual(outcome.code, "invalid_response")
                self.assertEqual(outcome.usage.kind, "unknown")
                self.assertEqual(outcome.provider, MOCK_IDENTITY)
                self.assertEqual(outcome.request_id, self.request.request_id)

    def test_reported_usage_can_keep_cost_unknown_without_calling_a_service(
        self,
    ) -> None:
        identity = ProviderIdentity(name="bedrock", model_id="fixture.model")
        metered: dict[str, object] = {
            "kind": "reported",
            "input_tokens": 54,
            "output_tokens": 2,
            "total_tokens": 56,
            "estimated_cost_microusd": None,
        }
        response = self.envelope(
            {
                "status": "refused",
                "reason": "policy_refusal",
                "provider": identity.model_dump(mode="json"),
                "usage": metered,
            }
        )
        result = validate_outcome(self.request, identity, response)
        self.assertEqual(result.status, "refused")
        self.assertEqual(result.usage.model_dump(mode="json"), metered)
