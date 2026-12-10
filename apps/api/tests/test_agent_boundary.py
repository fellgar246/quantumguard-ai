"""Replay the B20 scope and abstention fixtures without a provider or database."""

import json
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

from jsonschema.validators import Draft202012Validator
from pydantic import ValidationError

from app.access import Principal
from app.agents.boundary import (
    MAX_CALL_BYTES,
    MAX_RESULT_BYTES,
    AdmittedRead,
    VerifiedReadAccess,
    admit_tool,
    begin_iteration,
    complete_tool,
    finish_collection,
)
from app.agents.contracts import (
    ApplicationScope,
    ResourceScope,
    RunLimits,
    RunState,
    agent_schema,
)
from app.integrations.provider_contract import ProviderIdentity

FIXTURES = json.loads(
    (Path(__file__).parent / "fixtures/agents/scenarios.v1.json").read_text(
        encoding="utf-8"
    )
)
IDS = {name: UUID(value) for name, value in FIXTURES["ids"].items()}
NOW = datetime(2026, 12, 8, tzinfo=UTC)
SCOPE = ApplicationScope(
    organization_id=IDS["organization_id"], application_id=IDS["application_id"]
)
SESSION = Principal(
    IDS["organization_id"],
    IDS["actor_id"],
    "analyst",
    "private-session",
    "private-csrf",
    NOW + timedelta(hours=1),
)


def encode(value: object) -> bytes:
    return json.dumps(value).encode()


class AgentBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.initial_state = RunState(
            run_id=IDS["run_id"],
            scope=SCOPE,
            actor_id=IDS["actor_id"],
            provider=ProviderIdentity(
                name="mock", model_id="quantumguard.migration-review.v1"
            ),
            started_at=NOW,
            deadline=NOW + timedelta(seconds=60),
            required_tools=("get_application_context", "search_security_documents"),
        )
        self.access = VerifiedReadAccess(SESSION, SCOPE)

    def access_for(self, case_index: int) -> VerifiedReadAccess:
        resource = FIXTURES["reads"][case_index]["resource"]
        if resource is None:
            return self.access
        return replace(
            self.access, resource=ResourceScope.model_validate_json(encode(resource))
        )

    def admit_fixture(
        self, case_index: int, state: RunState | None = None
    ) -> AdmittedRead:
        admitted = admit_tool(
            state or self.initial_state,
            encode(FIXTURES["reads"][case_index]["call"]),
            self.access_for(case_index),
            now=NOW,
        )
        self.assertIsInstance(admitted, AdmittedRead)
        assert isinstance(admitted, AdmittedRead)
        return admitted

    def complete_fixture(self, index: int, state: RunState | None = None) -> RunState:
        admitted = self.admit_fixture(index, state)
        return complete_tool(
            admitted.state,
            admitted,
            encode(FIXTURES["reads"][index]["result"]),
            self.access_for(index),
            now=NOW,
        )

    def assert_abstained(
        self, outcome: RunState | AdmittedRead, reason: str
    ) -> RunState:
        self.assertIsInstance(outcome, RunState)
        assert isinstance(outcome, RunState)
        self.assertEqual(
            (outcome.state, outcome.abstention_reason), ("abstained", reason)
        )
        self.assertIsNone(outcome.pending)
        self.assertEqual(
            RunState.model_validate_json(outcome.model_dump_json()), outcome
        )
        return outcome

    def test_all_six_tools_collect_typed_references(self) -> None:
        state = self.initial_state
        for index, case in enumerate(FIXTURES["reads"]):
            with self.subTest(tool=case["call"]["name"]):
                state = self.complete_fixture(index, state)
                self.assertEqual(state.state, "collecting")
                self.assertEqual(state.counters.tool_calls, index + 1)
                self.assertEqual(
                    state.evidence[-1].model_dump(mode="json"),
                    case["result"]["evidence"],
                )
                self.assertIsNone(state.pending)
        ready = finish_collection(state, now=NOW)
        self.assertEqual(ready.state, "ready_for_draft")
        self.assertEqual(RunState.model_validate_json(ready.model_dump_json()), ready)

    def test_contract_schemas_accept_the_local_fixtures(self) -> None:
        for kind in ("state", "tool-call", "tool-result"):
            schema = agent_schema(kind)
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)
            if kind == "state":
                validator.validate(self.initial_state.model_dump(mode="json"))
            else:
                key = "call" if kind == "tool-call" else "result"
                for case in FIXTURES["reads"]:
                    validator.validate(case[key])
                if kind == "tool-call":
                    for call in FIXTURES["denied_calls"][:6]:
                        self.assertFalse(validator.is_valid(call))

    def test_wrong_scope_or_session_denies_without_reserving_a_call(self) -> None:
        foreign_scope = ApplicationScope(
            organization_id=IDS["foreign_org"], application_id=IDS["application_id"]
        )
        other_app = ApplicationScope(
            organization_id=IDS["organization_id"], application_id=IDS["foreign_app"]
        )
        denied = {
            "missing session": replace(self.access, principal=None),
            "viewer": replace(self.access, principal=replace(SESSION, role="viewer")),
            "expired session": replace(
                self.access, principal=replace(SESSION, expires_at=NOW)
            ),
            "foreign organization": VerifiedReadAccess(
                replace(SESSION, organization_id=IDS["foreign_org"]), foreign_scope
            ),
            "foreign application": replace(self.access, application=other_app),
            "foreign actor": replace(
                self.access, principal=replace(SESSION, user_id=IDS["foreign_actor"])
            ),
            "unresolved app": replace(self.access, application=None),
        }
        call = encode(FIXTURES["reads"][0]["call"])
        for label, access in denied.items():
            with self.subTest(label=label):
                denied_run = self.assert_abstained(
                    admit_tool(self.initial_state, call, access, now=NOW),
                    "access_denied",
                )
                self.assertEqual(denied_run.counters.tool_calls, 0)

    def test_exact_resource_must_belong_to_this_application(self) -> None:
        for index in (1, 2, 3):
            with self.subTest(tool=FIXTURES["reads"][index]["call"]["name"]):
                access = self.access_for(index)
                resource = access.resource
                assert resource is not None
                foreign_application = resource.application.model_copy(
                    update={
                        "organization_id": IDS["foreign_org"],
                    }
                )
                denied = (
                    None,
                    resource.model_copy(update={"application": foreign_application}),
                    resource.model_copy(
                        update={
                            "application": SCOPE.model_copy(
                                update={"application_id": IDS["foreign_app"]}
                            ),
                        }
                    ),
                    resource.model_copy(update={"resource_id": IDS["foreign_app"]}),
                    resource.model_copy(
                        update={"kind": "scan" if index != 1 else "assessment"}
                    ),
                )
                call = encode(FIXTURES["reads"][index]["call"])
                for bad_resource in denied:
                    self.assert_abstained(
                        admit_tool(
                            self.initial_state,
                            call,
                            replace(access, resource=bad_resource),
                            now=NOW,
                        ),
                        "access_denied",
                    )

    def test_unregistered_and_malformed_calls_fail_closed(self) -> None:
        denied_payloads = [encode(call) for call in FIXTURES["denied_calls"]]
        denied_payloads.extend(
            (
                b'{"name":"get_application_context","name":"get_application_context"}',
                b"[" * 1500,
                b" " * (MAX_CALL_BYTES + 1),
            )
        )
        for raw in denied_payloads:
            with self.subTest(call=raw[:70]):
                outcome = self.assert_abstained(
                    admit_tool(self.initial_state, raw, self.access, now=NOW),
                    "tool_denied",
                )
                self.assertEqual(outcome.counters.tool_calls, 0)

    def test_revalidates_current_session_and_resource_on_completion(self) -> None:
        admitted = self.admit_fixture(1)
        raw = encode(FIXTURES["reads"][1]["result"])
        for revoked in (replace(self.access_for(1), principal=None), self.access):
            with self.subTest(revoked=revoked):
                outcome = self.assert_abstained(
                    complete_tool(admitted.state, admitted, raw, revoked, now=NOW),
                    "access_denied",
                )
                self.assertEqual(outcome.evidence, ())

    def test_foreign_result_cannot_be_used_as_evidence_or_as_a_reason(self) -> None:
        admitted = self.admit_fixture(0)
        for status in ("available", "unavailable"):
            foreign_scope = {
                "organization_id": str(IDS["foreign_org"]),
                "application_id": str(IDS["application_id"]),
            }
            result = (
                FIXTURES["reads"][0]["result"] | {"scope": foreign_scope}
                if status == "available"
                else {
                    "status": status,
                    "scope": foreign_scope,
                    "reason": "evidence_expired",
                }
            )
            outcome = self.assert_abstained(
                complete_tool(
                    admitted.state, admitted, encode(result), self.access, now=NOW
                ),
                "access_denied",
            )
            self.assertEqual(outcome.evidence, ())

    def test_mismatched_and_oversized_results_are_rejected(self) -> None:
        inventory = FIXTURES["reads"][1]["result"]
        search = FIXTURES["reads"][4]["result"]
        compatibility = FIXTURES["reads"][5]["result"]
        results = (
            (
                0,
                encode(
                    {
                        "status": "unavailable",
                        "scope": SCOPE.model_dump(mode="json"),
                        "reason": "compatibility_unknown",
                    }
                ),
            ),
            (
                1,
                encode(
                    inventory
                    | {
                        "evidence": inventory["evidence"]
                        | {"scan_id": str(IDS["foreign_app"])}
                    }
                ),
            ),
            (
                1,
                encode(
                    inventory
                    | {
                        "evidence": inventory["evidence"]
                        | {"asset_type": "certificate"}
                    }
                ),
            ),
            (
                1,
                encode(
                    inventory
                    | {
                        "evidence": inventory["evidence"]
                        | {
                            "asset_ids": inventory["evidence"]["asset_ids"]
                            + ["sha256:" + "a" * 64],
                        }
                    }
                ),
            ),
            (
                4,
                encode(
                    search
                    | {
                        "evidence": search["evidence"]
                        | {
                            "citations": [
                                search["evidence"]["citations"][0]
                                | {"source_version": "1.0"}
                            ],
                        }
                    }
                ),
            ),
            (
                5,
                encode(
                    compatibility
                    | {
                        "evidence": compatibility["evidence"]
                        | {"library_version": "1.0.0"}
                    }
                ),
            ),
            (0, encode(search)),
            (0, b'{"status":"available","status":"unavailable"}'),
            (0, b" " * (MAX_RESULT_BYTES + 1)),
        )
        for index, raw in results:
            with self.subTest(tool=index, result=raw[:80]):
                admitted = self.admit_fixture(index)
                outcome = self.assert_abstained(
                    complete_tool(
                        admitted.state, admitted, raw, self.access_for(index), now=NOW
                    ),
                    "invalid_evidence",
                )
                self.assertEqual(outcome.evidence, ())

    def test_unavailable_evidence_terminates_without_fallback(self) -> None:
        for case in FIXTURES["unavailable"]:
            with self.subTest(reason=case["reason"]):
                index = case["read"]
                admitted = self.admit_fixture(index)
                raw = encode(
                    {
                        "status": "unavailable",
                        "scope": SCOPE.model_dump(mode="json"),
                        "reason": case["reason"],
                    }
                )
                outcome = self.assert_abstained(
                    complete_tool(
                        admitted.state, admitted, raw, self.access_for(index), now=NOW
                    ),
                    case["reason"],
                )
                self.assertEqual(outcome.evidence, ())
                self.assertEqual(finish_collection(outcome, now=NOW), outcome)
                self.assertEqual(
                    admit_tool(
                        outcome,
                        encode(FIXTURES["reads"][0]["call"]),
                        self.access,
                        now=NOW,
                    ),
                    outcome,
                )

    def test_run_needs_the_required_evidence_before_drafting(self) -> None:
        incomplete = self.complete_fixture(0)
        stopped = self.assert_abstained(
            finish_collection(incomplete, now=NOW), "missing_evidence"
        )
        self.assertEqual(stopped.evidence, incomplete.evidence)
        self.assertEqual(len(stopped.evidence), 1)

    def test_deadline_stops_admission_and_pending_results(self) -> None:
        call = encode(FIXTURES["reads"][0]["call"])
        self.assert_abstained(
            admit_tool(
                self.initial_state, call, self.access, now=self.initial_state.deadline
            ),
            "deadline_exceeded",
        )
        admitted = self.admit_fixture(0)
        self.assert_abstained(
            complete_tool(
                admitted.state,
                admitted,
                encode(FIXTURES["reads"][0]["result"]),
                self.access,
                now=self.initial_state.deadline,
            ),
            "deadline_exceeded",
        )
        self.assert_abstained(
            finish_collection(self.initial_state, now=self.initial_state.deadline),
            "deadline_exceeded",
        )

    def test_iteration_repair_and_tool_budgets(self) -> None:
        limits = RunLimits(
            iterations=3, schema_repairs=1, tool_calls=1, output_tokens=500
        )
        state = self.initial_state.model_copy(update={"limits": limits})
        repair = begin_iteration(state, now=NOW, schema_repair=True)
        self.assertEqual(
            (repair.counters.iterations, repair.counters.schema_repairs), (1, 1)
        )
        self.assert_abstained(
            begin_iteration(repair, now=NOW, schema_repair=True),
            "repair_limit_exceeded",
        )
        final_iteration = begin_iteration(begin_iteration(repair, now=NOW), now=NOW)
        self.assert_abstained(
            begin_iteration(final_iteration, now=NOW), "iteration_limit_exceeded"
        )
        exhausted = self.complete_fixture(0, state)
        self.assert_abstained(
            admit_tool(
                exhausted, encode(FIXTURES["reads"][0]["call"]), self.access, now=NOW
            ),
            "tool_limit_exceeded",
        )

    def test_pending_read_cannot_overlap_or_be_completed_twice(self) -> None:
        admitted = self.admit_fixture(0)
        call = encode(FIXTURES["reads"][0]["call"])
        result = encode(FIXTURES["reads"][0]["result"])
        self.assert_abstained(
            admit_tool(admitted.state, call, self.access, now=NOW), "read_in_progress"
        )
        self.assert_abstained(
            finish_collection(admitted.state, now=NOW), "read_in_progress"
        )
        complete = complete_tool(admitted.state, admitted, result, self.access, now=NOW)
        replay = self.assert_abstained(
            complete_tool(complete, admitted, result, self.access, now=NOW),
            "invalid_evidence",
        )
        self.assertEqual(len(replay.evidence), 1)

    def test_checkpoint_keeps_only_redacted_inputs_and_rejects_invalid_state(
        self,
    ) -> None:
        admitted = self.admit_fixture(4)
        serialized = admitted.state.model_dump_json()
        self.assertNotIn(FIXTURES["reads"][4]["call"]["query"], serialized)
        self.assertNotIn(FIXTURES["reads"][4]["call"]["query"], repr(admitted))
        self.assertNotIn(SESSION.token_digest, serialized)
        self.assertNotIn(SESSION.token_digest, repr(self.access))
        self.assertNotIn(SESSION.csrf_token, serialized)
        self.assertEqual(RunState.model_validate_json(serialized), admitted.state)
        model = admitted.state.model_dump(mode="json")
        for change in (
            {"graph_version": "2.0.0"},
            {"deadline": (NOW + timedelta(seconds=121)).isoformat()},
            {"pending": {"name": "search_security_documents", "ordinal": 2}},
            {"pending": None, "state": "ready_for_draft"},
            {"secret": "fixture"},
        ):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                RunState.model_validate_json(encode(model | change))
