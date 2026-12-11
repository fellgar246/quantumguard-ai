"""Check approval bindings and the lifecycle derived from decision facts."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import TestCase
from uuid import uuid4

from pydantic import ValidationError

from app.approvals.contracts import (
    ApprovalBinding,
    ApprovalClaim,
    ApprovalDecision,
    ApprovalFacts,
    ApprovalRevocation,
    binding_hash,
    canonical_binding_bytes,
    parse_binding,
)
from app.migration_plans.contracts import MigrationPlanContent, plan_content_hash

FIXTURES = Path(__file__).parent / "fixtures" / "migration_plans"
NOW = datetime(2026, 12, 10, 18, 0, tzinfo=UTC)


def fixture_content() -> MigrationPlanContent:
    raw = json.loads((FIXTURES / "revision.v1.json").read_bytes())["content"]
    return MigrationPlanContent.model_validate_json(json.dumps(raw))


def binding(**overrides: object) -> ApprovalBinding:
    content = fixture_content()
    created = ApprovalBinding.for_plan(
        content,
        plan_content_hash(content),
        validation_sha256="sha256:" + "b" * 64,
        requested_by=uuid4(),
        requested_at=NOW,
        expires_at=NOW + timedelta(hours=24),
    )
    return created.model_copy(update=overrides) if overrides else created


class ApprovalBindingTests(TestCase):
    def test_binding_is_canonical_and_hashes_every_bound_fact(self) -> None:
        bound = binding()
        raw = canonical_binding_bytes(bound)
        self.assertEqual(parse_binding(raw), bound)
        self.assertEqual(binding_hash(parse_binding(raw)), binding_hash(bound))
        content = fixture_content()
        self.assertEqual(bound.plan_hash, plan_content_hash(content))
        self.assertEqual(bound.snapshot_id, content.snapshot_id)
        unique = {step.target.model_dump_json(): step.target for step in content.steps}
        self.assertEqual(bound.targets, tuple(unique[key] for key in sorted(unique)))
        self.assertGreater(len(bound.targets), 1)
        for field, value in (
            ("plan_hash", "sha256:" + "c" * 64),
            ("snapshot_id", "sha256:" + "d" * 64),
            ("validation_sha256", "sha256:" + "e" * 64),
            ("policy_sha256", "sha256:" + "f" * 64),
            ("revision", bound.revision + 1),
            ("requested_by", uuid4()),
            ("expires_at", NOW + timedelta(hours=2)),
        ):
            with self.subTest(field=field):
                self.assertNotEqual(binding_hash(binding(**{field: value})), binding_hash(bound))

    def test_parse_rejects_non_canonical_or_ambiguous_bytes(self) -> None:
        raw = canonical_binding_bytes(binding())
        document = json.loads(raw)
        with self.assertRaises(ValueError):
            parse_binding(json.dumps(document, indent=1).encode())
        duplicate = raw.replace(b'{"application_id"', b'{"profile":"x","application_id"', 1)
        with self.assertRaises(ValueError):
            parse_binding(duplicate)
        with self.assertRaises(ValidationError):
            parse_binding(raw.replace(b"approval-binding.v1", b"approval-binding.v2"))

    def test_window_and_target_order_are_enforced(self) -> None:
        bound = binding()
        for hours in (0, 73):
            with self.subTest(hours=hours), self.assertRaises(ValidationError):
                ApprovalBinding.model_validate(
                    bound.model_dump() | {"expires_at": NOW + timedelta(hours=hours)}
                )
        if len(bound.targets) == 1:
            with self.assertRaises(ValidationError):
                ApprovalBinding.model_validate(
                    bound.model_dump() | {"targets": bound.targets * 2}
                )

    def test_reasons_reject_blank_and_control_text(self) -> None:
        for reason in ("   ", "line\x00break", "x" * 1001):
            with self.subTest(reason=reason[:8]), self.assertRaises(ValidationError):
                ApprovalRevocation(revoked_by=uuid4(), reason=reason, revoked_at=NOW)
        kept = ApprovalRevocation(
            revoked_by=uuid4(), reason="  Scope changed.\nRe-request.  ", revoked_at=NOW
        )
        self.assertEqual(kept.reason, "Scope changed.\nRe-request.")


class ApprovalStatusTests(TestCase):
    def facts(self, at: datetime, **events: object) -> ApprovalFacts:
        bound = binding()
        return ApprovalFacts(
            id=uuid4(),
            binding=bound,
            binding_sha256=binding_hash(bound),
            reason="Ready for review.",
            decision=events.get("decision"),  # type: ignore[arg-type]
            revocation=events.get("revocation"),  # type: ignore[arg-type]
            claim=events.get("claim"),  # type: ignore[arg-type]
            checked_at=at,
        )

    def test_precedence_is_revocation_rejection_expiry_then_decision(self) -> None:
        reviewer = uuid4()
        approved = ApprovalDecision(
            outcome="approved", reviewer_id=reviewer, reason="Checked.", decided_at=NOW
        )
        rejected = approved.model_copy(update={"outcome": "rejected"})
        revoked = ApprovalRevocation(revoked_by=reviewer, reason="Withdrawn.", revoked_at=NOW)
        claimed = ApprovalClaim(claimed_by=reviewer, claimed_at=NOW)
        later = NOW + timedelta(hours=25)
        cases: tuple[tuple[dict[str, object], datetime, str], ...] = (
            ({}, NOW, "pending"),
            ({}, later, "expired"),
            ({"decision": approved}, NOW, "approved"),
            ({"decision": approved, "claim": claimed}, NOW, "approved"),
            ({"decision": approved}, later, "expired"),
            ({"decision": rejected}, later, "rejected"),
            ({"revocation": revoked}, NOW, "revoked"),
            ({"decision": approved, "revocation": revoked}, later, "revoked"),
        )
        for events, at, expected in cases:
            with self.subTest(events=sorted(events), at=at):
                self.assertEqual(self.facts(at, **events).status, expected)
        self.assertEqual(
            self.facts(NOW + timedelta(hours=24)).status, "expired",
            "The request expires exactly at its deadline.",
        )
