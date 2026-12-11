"""Exercise approval-bound lab remediation in disposable PostgreSQL."""

import json
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier
from typing import Any
from unittest.mock import patch
from uuid import UUID, uuid4

from pydantic import SecretStr
from sqlalchemy import RowMapping, text
from sqlalchemy.exc import DBAPIError

from app.access import context_value
from app.agents.contracts import SearchEvidence
from app.agents.workflow import EvidencePlan, run_review, start_review
from app.database import Database
from app.knowledge.ingest import ingest_snapshot
from app.knowledge.manifest import SourceManifest, load_manifest
from app.knowledge.store import activate_source, register_source
from app.migration_plans.contracts import MigrationPlanContent
from app.migration_plans.safety import ValidationPolicy, load_validation_policy
from app.migration_plans.store import save_revision
from app.provision import configure_scan_worker
from app.remediations.lab import TEMPLATES, read_lab
from app.remediations.store import execute_remediation, start_remediation
from app.scan_worker import ScanWorker
from app.scanner_contract import FORMAT_NAMES, ScannerReportV13
from app.settings import Settings
from integration.test_agent_checkpoints import agent_request
from integration.test_agent_knowledge import Caller
from integration.test_approvals import (
    SECOND_ADMIN_EMAIL,
    VIEWER_EMAIL,
    ApprovalTestCase,
)
from integration.test_migration_plan_store import FIXTURES as PLAN_FIXTURES
from integration.test_scan_jobs import ADMIN_EMAIL, ANALYST_EMAIL

REMEDIATION_FIXTURES = Path(__file__).parents[1] / "tests" / "fixtures" / "remediations"
LAB_POLICY = REMEDIATION_FIXTURES / "lab-policy.v1.json"
DIGEST_SOURCE = "synthetic-digest-guidance"
DIGEST_SEARCH: dict[str, object] = {
    "name": "search_security_documents",
    "query": "Legacy digest",
    "top_k": 1,
    "sources": [{"source_id": DIGEST_SOURCE, "version": "1.0"}],
}
(TEMPLATE,) = TEMPLATES


def digest_source() -> SourceManifest:
    document = load_manifest(
        REMEDIATION_FIXTURES / "digest-sources.v1.json"
    ).model_dump(mode="json")
    (source,) = document["sources"]
    source["canonical_url"] = source["canonical_url"].replace(".example/", ".test/")
    source["artifact"]["url"] = source["artifact"]["url"].replace(".example/", ".test/")
    source["usage"]["terms_url"] = source["usage"]["terms_url"].replace(
        ".example/", ".test/"
    )
    return SourceManifest.model_validate_json(
        json.dumps(document | {"kind": "official"})
    )


def observation(algorithm: str, line: int) -> dict[str, object]:
    return {
        "asset_type": "algorithm",
        "algorithm_id": algorithm,
        "asset_id": "sha256:" + ("c" if algorithm == "md5" else "d") * 64,
        "key_size_bits": None,
        "operation": "hash_initialization",
        "purpose": "hashing",
        "language": "python",
        "path": f"source/{'a' * 64}.py",
        "line_start": line,
        "line_end": line,
        "detection_method": "ast",
        "usage_level": "imported",
        "confidence": "high",
        "rule_id": "DISC-PY-HASHLIB-001",
        "evidence_hash": f"sha256:{line:064x}",
    }


def digest_plan(
    request: Any,
    *,
    organization_id: UUID,
    application_id: UUID,
    repository_id: UUID,
    base: str,
    policy: ValidationPolicy,
    matrix_version: str,
) -> MigrationPlanContent:
    """Run a digest evidence review and draft the reviewed lab step from its citations."""
    evidence = EvidencePlan.model_validate_json(json.dumps({"calls": [DIGEST_SEARCH]}))
    run = start_review(
        request, application_id=application_id, submission_id=uuid4(), plan=evidence
    )
    complete = run_review(request, run_id=run.state.run_id, plan=evidence)
    if complete.state.state != "draft_ready":
        raise RuntimeError("The digest review did not produce a draft.")
    (search,) = (
        item for item in complete.state.evidence if isinstance(item, SearchEvidence)
    )
    reviewed = next(
        item
        for item in policy.reviewed_steps
        if item.step.id == TEMPLATE.reviewed_step_id
    ).model_dump(mode="json")
    baseline = json.loads((PLAN_FIXTURES / "revision.v1.json").read_bytes())["content"]
    return MigrationPlanContent.model_validate_json(
        json.dumps(
            baseline
            | {
                "plan_id": str(uuid4()),
                "tenant_id": str(organization_id),
                "application_id": str(application_id),
                "repository_id": str(repository_id),
                "snapshot_id": base,
                "source_run_id": str(complete.state.run_id),
                "assessment_id": None,
                "finding_ids": [],
                "provider": complete.state.provider.model_dump(mode="json"),
                "policy_version": policy.version,
                "policy_sha256": policy.digest(),
                "corpus_version": search.corpus_sha256,
                "compatibility_matrix_version": matrix_version,
                "steps": [reviewed["step"]],
                "citations": [c.model_dump(mode="json") for c in search.citations],
                "compatibility_checks": [],
                "test_plan": reviewed["test_plan"],
                "rollback": reviewed["rollback"],
            }
        )
    )


def complete_scans(
    worker_database: Database,
    organization_id: UUID,
    reports: dict[str, list[dict[str, object]]],
) -> None:
    """Complete queued scans with the synthetic observations of their snapshot."""
    worker = ScanWorker(worker_database, organization_id)
    while (lease := worker.claim_next()) is not None:
        scope = worker.snapshot_scope(lease)
        if scope is None or not worker.start_dispatch(lease, scope, lambda: None):
            raise RuntimeError("The synthetic scan could not start.")
        report = ScannerReportV13.model_validate_json(
            json.dumps(
                {
                    "schema_version": "1.3",
                    "scanner_version": "0.4.0",
                    "snapshot_id": scope.snapshot,
                    "config_hash": "sha256:" + "e" * 64,
                    "registry_version": "1.0.0",
                    "registry_digest": "sha256:" + "f" * 64,
                    "started_at": "2025-01-01T00:00:00Z",
                    "duration_ms": 1,
                    "status": "completed",
                    "coverage": {
                        "files_eligible": 1,
                        "files_analyzed": 1,
                        "files_skipped": 0,
                        "bytes_read": 32,
                        "traversal_complete": True,
                    },
                    "language_coverage": [
                        {
                            "language": language,
                            "files_eligible": int(language == "python"),
                            "files_analyzed": int(language == "python"),
                            "files_skipped": 0,
                            "parse_errors": 0,
                            "parser_failures": 0,
                            "unsupported_files": 0,
                            "limited_files": 0,
                        }
                        for language in FORMAT_NAMES
                    ],
                    "warnings": [],
                    "evidence": reports[scope.snapshot],
                }
            )
        )
        if not worker.finish_dispatch(lease, report):
            raise RuntimeError("The synthetic scan could not be published.")


class RemediationTestCase(ApprovalTestCase):
    def setUp(self) -> None:
        super().setUp()
        org = self.alpha.organization_id
        manifest = digest_source()
        snapshot = REMEDIATION_FIXTURES / "digest-guidance-v1.txt"
        register_source(self.owner, manifest, DIGEST_SOURCE, "1.0", snapshot)
        activate_source(self.owner, manifest, DIGEST_SOURCE, "1.0")
        (self.digest_chunk,) = ingest_snapshot(
            manifest, DIGEST_SOURCE, "1.0", snapshot
        )["chunks"]
        self.index(org)
        # Draft a reviewed library plan against the new corpus before switching policy.
        _, self.library_content = self.draft(self.caller, self.alpha_grant, uuid4())
        self.lab_root = Settings.from_env().remediation_lab_root
        self.assertIsNotNone(self.lab_root)
        self.policy = load_validation_policy(LAB_POLICY)
        self.runtime_settings = self.runtime_settings.model_copy(
            update={"migration_plan_policy_file": LAB_POLICY}
        )
        self.requester = self.signed_in(ANALYST_EMAIL, organization_id=org)
        self.reviewer = self.signed_in(ADMIN_EMAIL, organization_id=org)
        self.second = self.signed_in(SECOND_ADMIN_EMAIL, organization_id=org)
        self.viewer = self.signed_in(VIEWER_EMAIL, organization_id=org)
        settings = Settings.from_env()
        password = str(uuid4())
        with patch.dict("os.environ", {"QG_SCAN_WORKER_DB_PASSWORD": password}):
            configure_scan_worker(settings)
        self.worker_database = Database(
            settings.model_copy(
                update={
                    "db_user": "quantumguard_scan_worker",
                    "db_password": SecretStr(password),
                }
            )
        )
        self.addCleanup(self.worker_database.engine.dispose)

    def lab_plan(
        self, root: Path
    ) -> tuple[dict[str, Any], RowMapping, MigrationPlanContent]:
        """Seal, validate and approve a digest plan bound to the fixture under root."""
        base = read_lab(root, TEMPLATE.fixture).snapshot()
        with self.owner.transaction() as session:
            grant = self.add_scope(session, self.alpha, f"Lab {uuid4()}", base)
            # Outlive the longest approval window so expiry is the only boundary.
            session.execute(
                text("""
                UPDATE quantumguard.authorizations
                SET expires_at = now() + interval '7 days' WHERE id = :grant
            """),
                {"grant": grant},
            )
        scope = self.scope(grant)
        content = digest_plan(
            agent_request(*self.requester),
            organization_id=self.alpha.organization_id,
            application_id=scope["application_id"],
            repository_id=scope["repository_id"],
            base=base,
            policy=self.policy,
            matrix_version=self.matrix.version,
        )
        return self.approve(content), scope, content

    def approve(self, content: MigrationPlanContent) -> dict[str, Any]:
        sealed = save_revision(agent_request(*self.requester), content)
        client, headers = self.requester
        path = f"/api/v1/migration-plans/{content.plan_id}"
        validated = client.post(
            path + "/validate",
            headers=headers,
            json={"revision": 1, "plan_hash": sealed.plan_hash},
        )
        self.assertEqual(
            validated.json()["report"]["status"], "validated", validated.text
        )
        requested = client.post(
            path + "/approval-requests",
            headers=headers,
            json={
                "revision": 1,
                "plan_hash": sealed.plan_hash,
                "reason": "Ready for review.",
            },
        )
        self.assertEqual(requested.status_code, 201, requested.text)
        status, approved = self.act(self.reviewer, requested.json())
        self.assertEqual(status, 200, approved)
        return approved

    def remediate(
        self, caller: Caller, approval: dict[str, Any], **overrides: object
    ) -> tuple[int, dict[str, Any]]:
        client, headers = caller
        response = client.post(
            "/api/v1/remediations",
            headers=headers,
            json={
                "approval_id": approval["id"],
                "binding_sha256": approval["binding_sha256"],
            }
            | overrides,
        )
        payload = response.json()
        assert isinstance(payload, dict)
        return response.status_code, payload

    def request_for(self, caller: Caller) -> Any:
        request = agent_request(*caller)
        request.state.correlation_id = str(uuid4())
        return request

    def facts(self, remediation_id: str) -> list[str]:
        with self.owner.transaction() as session:
            return list(
                session.execute(
                    text("""
                    SELECT kind FROM quantumguard.remediation_events
                    WHERE remediation_id = :id ORDER BY occurred_at, kind
                """),
                    {"id": remediation_id},
                ).scalars()
            )

    def effect_rows(self, application_id: UUID) -> tuple[int, int]:
        with self.owner.transaction() as session:
            grants = session.scalar(
                text(
                    "SELECT count(*) FROM quantumguard.authorizations WHERE application_id = :app"
                ),
                {"app": application_id},
            )
            scans = session.scalar(
                text(
                    "SELECT count(*) FROM quantumguard.scan_jobs WHERE application_id = :app"
                ),
                {"app": application_id},
            )
        return int(grants), int(scans)

    def finish_scans(self, reports: dict[str, list[dict[str, object]]]) -> None:
        """Complete queued scans with the synthetic observations of their snapshot."""
        complete_scans(self.worker_database, self.alpha.organization_id, reports)

    def base_scan(self, scope: RowMapping) -> None:
        with self.owner.transaction() as session:
            grant = session.scalar(
                text("""
                SELECT id FROM quantumguard.authorizations
                WHERE application_id = :app AND snapshot = :snapshot
            """),
                {"app": scope["application_id"], "snapshot": scope["snapshot"]},
            )
        self.submit(self.alpha, grant, str(uuid4()))

    def viewer_id(self) -> UUID:
        with self.owner.transaction() as session:
            return UUID(
                str(
                    session.scalar(
                        text("SELECT id FROM quantumguard.users WHERE email = :email"),
                        {"email": VIEWER_EMAIL},
                    )
                )
            )


class RemediationLifecycleTests(RemediationTestCase):
    def test_one_claim_patches_checks_rescans_and_reassesses_the_bound_fixture(
        self,
    ) -> None:
        assert self.lab_root is not None
        approval, scope, _ = self.lab_plan(self.lab_root)
        self.denied(self.remediate(self.viewer, approval), 403, "role_denied")
        with patch("app.integrations.mock_provider.MockProvider.invoke") as invoke:
            status, remediation = self.remediate(self.requester, approval)
            invoke.assert_not_called()
        self.assertEqual(status, 201, remediation)
        self.assertEqual(remediation["status"], "rescan_queued")
        self.assertEqual(remediation["external_effect"], "none")
        self.assertEqual(remediation["pull_request"], "disabled")
        self.assertEqual(remediation["base_snapshot"], scope["snapshot"])
        self.assertEqual(remediation["binding_sha256"], approval["binding_sha256"])
        self.assertEqual(remediation["template"]["id"], TEMPLATE.id)
        patch_view = remediation["patch"]
        self.assertIn(
            "+from hashlib import sha256 as legacy_digest", patch_view["content"]
        )
        self.assertEqual(patch_view["changed_paths"], ["example.py"])
        self.assertEqual(remediation["check"]["status"], "passed")
        self.assertEqual(remediation["rescan"]["status"], "queued")
        self.assertEqual(
            self.facts(remediation["id"]), ["patched", "checked", "rescan_requested"]
        )
        self.assertEqual(self.events(approval["id"]), ["approved", "claimed"])
        with self.owner.transaction() as session:
            grant = (
                session.execute(
                    text("SELECT * FROM quantumguard.authorizations WHERE id = :id"),
                    {"id": patch_view["authorization_id"]},
                )
                .mappings()
                .one()
            )
            scan_snapshot = session.scalar(
                text("SELECT snapshot FROM quantumguard.scan_jobs WHERE id = :id"),
                {"id": remediation["rescan"]["scan_id"]},
            )
        self.assertEqual(grant["snapshot"], patch_view["result_snapshot"])
        self.assertEqual(grant["repository_id"], scope["repository_id"])
        self.assertEqual(scan_snapshot, patch_view["result_snapshot"])
        events = [row["event_type"] for row in self.audits(remediation["id"])]
        self.assertEqual(events, ["remediation.requested", "remediation.patched"])

        replayed = self.remediate(self.requester, approval)
        self.assertEqual((replayed[0], replayed[1]["id"]), (200, remediation["id"]))
        self.denied(self.remediate(self.second, approval), 409, "approval_claimed")
        self.denied(
            self.remediate(
                self.requester, approval, binding_sha256="sha256:" + "0" * 64
            ),
            409,
            "approval_conflict",
        )
        self.assertEqual(self.effect_rows(scope["application_id"]), (2, 1))

        client, headers = self.reviewer
        path = f"/api/v1/remediations/{remediation['id']}"
        early = client.post(path + "/reassessment", headers=headers)
        self.assertEqual(early.json()["code"], "rescan_incomplete", early.text)
        self.finish_scans({patch_view["result_snapshot"]: [observation("sha-256", 4)]})
        missing = client.post(path + "/reassessment", headers=headers)
        self.assertEqual(missing.json()["code"], "baseline_unavailable", missing.text)
        self.base_scan(scope)
        self.finish_scans(
            {scope["snapshot"]: [observation("md5", 3), observation("sha-256", 4)]}
        )
        ready = client.get(path, headers=headers).json()
        self.assertEqual(ready["status"], "reassessment_ready")
        self.assertTrue(ready["permissions"]["reassess"])
        reassessed = client.post(path + "/reassessment", headers=headers)
        self.assertEqual(reassessed.status_code, 200, reassessed.text)
        body = reassessed.json()
        self.assertEqual(body["status"], "reassessed")
        self.assertEqual(body["reassessment"]["not_observed"], 1)
        again = client.post(path + "/reassessment", headers=headers).json()
        self.assertEqual(again["reassessment"], body["reassessment"])
        diff = client.get(
            "/api/v1/cboms/diff",
            headers=headers,
            params={
                "from_id": body["reassessment"]["from_version_id"],
                "to_id": body["reassessment"]["to_version_id"],
            },
        ).json()
        self.assertEqual(
            [change["change"] for change in diff["changes"]], ["not_observed"]
        )
        listed = client.get(
            "/api/v1/remediations",
            headers=headers,
            params={"approval_id": approval["id"]},
        ).json()
        self.assertEqual([item["id"] for item in listed["items"]], [remediation["id"]])
        foreign = self.signed_in(organization_id=self.beta.organization_id)
        self.assertEqual(foreign[0].get(path, headers=foreign[1]).status_code, 404)

    def test_revocation_staleness_and_lab_changes_before_the_effect_have_no_effect(
        self,
    ) -> None:
        assert self.lab_root is not None
        with tempfile.TemporaryDirectory() as scratch:
            copy = Path(scratch) / "labs"
            shutil.copytree(self.lab_root / TEMPLATE.fixture, copy / TEMPLATE.fixture)
            cases = (
                "revoked",
                "superseded",
                "base_changed",
                "lab_unavailable",
                "lab_unsafe",
            )
            for case in cases:
                with self.subTest(case=case):
                    approval, scope, content = self.lab_plan(copy)
                    request = self.request_for(self.requester)
                    started = start_remediation(
                        request,
                        approval_id=UUID(approval["id"]),
                        expected_binding=approval["binding_sha256"],
                        policy=self.policy,
                    )
                    root: Path | None = copy
                    expected = "approval_revoked"
                    if case == "revoked":
                        status, _ = self.act(self.requester, approval, "revoke")
                        self.assertEqual(status, 200)
                    elif case == "superseded":
                        save_revision(
                            agent_request(*self.requester),
                            content.model_copy(
                                update={"revision": 2, "summary": "A later revision."}
                            ),
                        )
                        expected = "approval_stale"
                    elif case == "base_changed":
                        target = copy / TEMPLATE.fixture / "example.py"
                        original = target.read_bytes()
                        target.write_bytes(original + b"\n")
                        expected = "base_changed"
                    elif case == "lab_unavailable":
                        root, expected = None, "lab_unavailable"
                    else:
                        link = copy / TEMPLATE.fixture / "escape.py"
                        link.symlink_to(Path(scratch))
                        expected = "lab_unsafe"
                    execute_remediation(
                        request,
                        remediation_id=started.remediation_id,
                        policy=self.policy,
                        lab_root=root,
                    )
                    if case == "base_changed":
                        target.write_bytes(original)
                    elif case == "lab_unsafe":
                        link.unlink()
                    client, headers = self.requester
                    view = client.get(
                        f"/api/v1/remediations/{started.remediation_id}",
                        headers=headers,
                    ).json()
                    self.assertEqual(
                        (view["status"], view["denial"]), ("denied", expected)
                    )
                    self.assertIsNone(view["patch"])
                    self.assertEqual(
                        self.facts(str(started.remediation_id)), ["denied"]
                    )
                    self.assertEqual(self.effect_rows(scope["application_id"]), (1, 0))
                    # A replay after a denial neither retries nor produces an effect.
                    execute_remediation(
                        request,
                        remediation_id=started.remediation_id,
                        policy=self.policy,
                        lab_root=copy,
                    )
                    self.assertEqual(
                        self.facts(str(started.remediation_id)), ["denied"]
                    )

    def test_wrong_hash_and_unreviewed_templates_leave_the_approval_unclaimed(
        self,
    ) -> None:
        assert self.lab_root is not None
        approval, _, _ = self.lab_plan(self.lab_root)
        self.denied(
            self.remediate(
                self.requester, approval, binding_sha256="sha256:" + "0" * 64
            ),
            409,
            "approval_conflict",
        )
        self.assertEqual(self.events(approval["id"]), ["approved"])
        approved = self.approve(
            self.library_content.model_copy(
                update={
                    "policy_version": self.policy.version,
                    "policy_sha256": self.policy.digest(),
                }
            )
        )
        self.denied(
            self.remediate(self.requester, approved), 422, "template_unavailable"
        )
        self.assertEqual(self.events(approved["id"]), ["approved"])
        pending, _, _ = self.lab_plan(self.lab_root)
        self.assertEqual(self.events(pending["id"]), ["approved"])

    def test_replay_after_an_interrupted_claim_resumes_the_single_effect(self) -> None:
        assert self.lab_root is not None
        approval, scope, _ = self.lab_plan(self.lab_root)
        # The claim commits before the effect, as if the process stopped in between.
        started = start_remediation(
            self.request_for(self.requester),
            approval_id=UUID(approval["id"]),
            expected_binding=approval["binding_sha256"],
            policy=self.policy,
        )
        path = f"/api/v1/remediations/{started.remediation_id}"
        for caller, execute in ((self.requester, True), (self.second, False)):
            client, headers = caller
            view = client.get(path, headers=headers).json()
            self.assertEqual(
                (view["status"], view["permissions"]["execute"]), ("claimed", execute)
            )
        self.assertEqual(self.effect_rows(scope["application_id"]), (1, 0))
        self.denied(self.remediate(self.second, approval), 409, "approval_claimed")
        status, resumed = self.remediate(self.requester, approval)
        self.assertEqual((status, resumed["id"]), (200, str(started.remediation_id)))
        self.assertEqual(resumed["status"], "rescan_queued")
        status, replayed = self.remediate(self.requester, approval)
        self.assertEqual((status, replayed["patch"]), (200, resumed["patch"]))
        self.assertEqual(
            self.facts(resumed["id"]), ["patched", "checked", "rescan_requested"]
        )
        self.assertEqual(self.events(approval["id"]), ["approved", "claimed"])
        self.assertEqual(self.effect_rows(scope["application_id"]), (2, 1))

    def test_failed_fixed_check_records_the_patch_without_a_rescan(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            fixture = root / TEMPLATE.fixture
            fixture.mkdir()
            (fixture / "example.py").write_bytes(
                b"import hashlib\nfrom hashlib import md5 as legacy_digest\n"
                b"fallback = hashlib.new('md5')\n"
            )
            approval, scope, _ = self.lab_plan(root)
            request = self.request_for(self.requester)
            started = start_remediation(
                request,
                approval_id=UUID(approval["id"]),
                expected_binding=approval["binding_sha256"],
                policy=self.policy,
            )
            execute_remediation(
                request,
                remediation_id=started.remediation_id,
                policy=self.policy,
                lab_root=root,
            )
        client, headers = self.requester
        view = client.get(
            f"/api/v1/remediations/{started.remediation_id}", headers=headers
        ).json()
        self.assertEqual(view["status"], "test_failed")
        self.assertEqual(
            (view["check"]["status"], view["check"]["code"]),
            ("failed", "legacy_digest_present"),
        )
        self.assertIsNone(view["rescan"])
        self.assertEqual(self.effect_rows(scope["application_id"]), (2, 0))

    def test_simultaneous_operators_claim_once_and_execute_once(self) -> None:
        assert self.lab_root is not None
        approval, scope, _ = self.lab_plan(self.lab_root)
        ready = Barrier(4)

        def submit(caller: Caller) -> tuple[int, dict[str, Any]]:
            ready.wait(timeout=5)
            return self.remediate(caller, approval)

        callers = (self.requester, self.requester, self.reviewer, self.second)
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(submit, callers))
        created = [body for status, body in results if status == 201]
        self.assertEqual(len(created), 1, results)
        winner = created[0]
        for status, body in results:
            if status == 200:
                self.assertEqual(body["id"], winner["id"])
            elif status != 201:
                self.assertEqual((status, body["code"]), (409, "approval_claimed"))
        self.assertEqual(self.events(approval["id"]), ["approved", "claimed"])
        self.assertEqual(
            self.facts(winner["id"]), ["patched", "checked", "rescan_requested"]
        )
        self.assertEqual(self.effect_rows(scope["application_id"]), (2, 1))

    def test_facts_are_append_only_and_database_rechecks_the_effect(self) -> None:
        assert self.lab_root is not None
        approval, scope, _ = self.lab_plan(self.lab_root)
        request = self.request_for(self.requester)
        started = start_remediation(
            request,
            approval_id=UUID(approval["id"]),
            expected_binding=approval["binding_sha256"],
            policy=self.policy,
        )
        status, _ = self.act(self.reviewer, approval, "revoke")
        self.assertEqual(status, 200)
        grant = uuid4()
        with self.owner.transaction() as session:
            session.execute(
                text("""
                INSERT INTO quantumguard.authorizations
                    (organization_id, application_id, id, repository_id, snapshot, granted_by,
                     granted_at, expires_at)
                VALUES (:org, :app, :id, :repo, :snapshot, :user, now(), now() + interval '1 hour')
            """),
                {
                    "org": self.alpha.organization_id,
                    "app": scope["application_id"],
                    "id": grant,
                    "repo": scope["repository_id"],
                    "snapshot": "sha256:" + "9" * 64,
                    "user": self.analyst.user_id,
                },
            )
        forged = {
            "org": self.alpha.organization_id,
            "id": started.remediation_id,
            "grant": grant,
            "patch": b"--- a\n",
        }
        patched = """
            INSERT INTO quantumguard.remediation_events
                (organization_id, remediation_id, kind, actor_id, patch, patch_sha256,
                 identity_sha256, result_snapshot, changed_paths, authorization_id)
            VALUES (:org, :id, 'patched', :actor, :patch,
                'sha256:' || encode(sha256(:patch), 'hex'), 'sha256:' || repeat('1', 64),
                'sha256:' || repeat('9', 64), '[]'::jsonb, :grant)
        """
        for actor, expected in (
            (self.analyst.user_id, "55000"),
            (self.alpha.user_id, "42501"),
        ):
            with self.subTest(actor=actor):
                with (
                    self.assertRaises(DBAPIError) as refused,
                    self.runtime.transaction() as session,
                ):
                    context_value(session, "organization", self.alpha.organization_id)
                    context_value(session, "user", self.analyst.user_id)
                    session.execute(text(patched), forged | {"actor": actor})
                self.assertEqual(
                    getattr(refused.exception.orig, "sqlstate", None), expected
                )
        claimed, _, _ = self.lab_plan(self.lab_root)
        start_remediation(
            self.request_for(self.requester),
            approval_id=UUID(claimed["id"]),
            expected_binding=claimed["binding_sha256"],
            policy=self.policy,
        )
        with self.owner.transaction() as session:
            expires_at = session.scalar(
                text(
                    "SELECT expires_at FROM quantumguard.approval_requests WHERE id = :id"
                ),
                {"id": claimed["id"]},
            )
            allowed = text(
                "SELECT quantumguard.approval_effect_allowed(:org, :id, :actor, :at)"
            )
            values = {
                "org": self.alpha.organization_id,
                "id": claimed["id"],
                "actor": self.analyst.user_id,
            }
            self.assertTrue(
                session.scalar(
                    allowed, values | {"at": expires_at - timedelta(seconds=1)}
                )
            )
            self.assertFalse(session.scalar(allowed, values | {"at": expires_at}))
            self.assertFalse(
                session.scalar(
                    allowed,
                    values
                    | {
                        "actor": self.viewer_id(),
                        "at": expires_at - timedelta(seconds=1),
                    },
                )
            )
        fresh, _, _ = self.lab_plan(self.lab_root)
        unclaimed = {
            "org": self.alpha.organization_id,
            "approval": fresh["id"],
            "binding": fresh["binding_sha256"],
            "user": self.analyst.user_id,
        }
        with (
            self.assertRaises(DBAPIError) as forged_start,
            self.runtime.transaction() as session,
        ):
            context_value(session, "organization", self.alpha.organization_id)
            context_value(session, "user", self.analyst.user_id)
            session.execute(
                text("""
                INSERT INTO quantumguard.remediations
                    (organization_id, id, approval_id, binding_sha256, plan_id, revision,
                     plan_hash, application_id, repository_id, base_snapshot, template_id,
                     template_version, requested_by)
                SELECT organization_id, gen_random_uuid(), id, binding_sha256, plan_id,
                    revision, plan_hash, application_id, repository_id, snapshot,
                    'lab-python-digest-sha256', '1.0.0', :user
                FROM quantumguard.approval_requests WHERE id = :approval
            """),
                unclaimed,
            )
        self.assertEqual(
            getattr(forged_start.exception.orig, "sqlstate", None), "55000"
        )
        for table, statement in (
            (
                "remediations",
                "UPDATE quantumguard.remediations SET template_version = '9.9.9'",
            ),
            ("remediation_events", "DELETE FROM quantumguard.remediation_events"),
            ("remediation_events", "TRUNCATE quantumguard.remediation_events"),
        ):
            with self.subTest(table=table, statement=statement):
                with (
                    self.assertRaises(DBAPIError) as mutated,
                    self.owner.transaction() as session,
                ):
                    session.execute(text(statement))
                self.assertEqual(
                    getattr(mutated.exception.orig, "sqlstate", None), "55000"
                )
