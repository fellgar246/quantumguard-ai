import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import skipUnless
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.access import Principal
from app.tls_executor import TLSDenial, TLSResult, execute_isolated_tls, read_message
from app.tls_worker import run_tls_job
from integration.test_tls_scans import PROFILE, ROUTE, TLSScanTestCase

LAB_DIR = os.environ.get("QG_TLS_EXECUTOR_FIXTURES")


@skipUnless(LAB_DIR, "isolated TLS lab harness only")
class TLSExecutorTests(TLSScanTestCase):
    def setUp(self) -> None:
        super().setUp()
        assert LAB_DIR is not None
        self.lab = Path(LAB_DIR)
        self.socket = self.lab / "executor.sock"
        self.manifest = json.loads(
            (self.lab / "manifest.json").read_text(encoding="utf-8")
        )

    def fixture_scope(
        self,
        client: TestClient,
        headers: dict[str, str],
        principal: Principal,
        host: str,
        *,
        profile: str = PROFILE,
    ) -> dict[str, str]:
        return self.endpoint_grant(
            client,
            headers,
            principal,
            host=host,
            port=self.manifest["targets"][host],
            profile=profile,
            trust_bundle=self.manifest["trust_bundle_id"],
        )

    def test_live_handshakes_and_tenant_isolation(self) -> None:
        alpha, headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, foreign_headers = self.signed_in(
            organization_id=self.beta.organization_id
        )
        for host, profile, expected, group in (
            ("service.test", PROFILE, "confirmed_hybrid", 4588),
            ("classical.test", "tls13-x25519-v1", "classical_observed", 29),
        ):
            with self.subTest(host=host):
                scope = self.fixture_scope(
                    alpha, headers, self.alpha, host, profile=profile
                )
                job = self.enqueue(alpha, headers, scope)
                self.assertEqual(
                    beta.post(ROUTE, headers=foreign_headers, json=scope).status_code,
                    404,
                )
                self.assertFalse(
                    run_tls_job(
                        self.worker, self.beta.organization_id, job, self.socket
                    )
                )
                if host == "classical.test":
                    process = subprocess.run(
                        [
                            sys.executable,
                            "-m",
                            "app.tls_worker",
                            str(self.alpha.organization_id),
                            str(job),
                            "--socket",
                            str(self.socket),
                        ],
                        env=os.environ
                        | {
                            "QG_DB_USER": self.worker_settings.db_user,
                            "QG_DB_PASSWORD": self.worker_settings.db_password.get_secret_value(),
                        },
                        capture_output=True,
                        text=True,
                        timeout=12,
                        check=False,
                    )
                    self.assertEqual(process.returncode, 0, process.stderr)
                else:
                    self.assertTrue(
                        run_tls_job(
                            self.worker, self.alpha.organization_id, job, self.socket
                        )
                    )
                self.assertFalse(
                    run_tls_job(
                        self.worker, self.alpha.organization_id, job, self.socket
                    )
                )
                self.assertEqual(
                    beta.get(f"{ROUTE}/{job}", headers=foreign_headers).status_code, 404
                )
                result = self.read(alpha, headers, job)
                self.assertEqual(result["status"], "completed")
                attempt = result["attempt"]
                assert isinstance(attempt, dict)
                evidence = attempt["evidence"]
                self.assertEqual(evidence["outcome"], "verified")
                self.assertEqual(evidence["profile_capability"], "confirmed")
                self.assertEqual(evidence["key_establishment"], expected)
                self.assertEqual(evidence["negotiation"]["group"]["id"], group)
                self.assertEqual(evidence["server_identity"], "verified")
                self.assertEqual(evidence["certificate_trust"], "verified")
                self.assertEqual(evidence["source"], "fixture")

    def test_timeout_and_incompatible_hybrid_publish_inconclusive_evidence(
        self,
    ) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        for host, reason in (
            ("timeout.test", "timeout"),
            ("classical.test", "handshake_failed"),
        ):
            with self.subTest(host=host):
                scope = self.fixture_scope(client, headers, self.alpha, host)
                job = self.enqueue(client, headers, scope)
                self.assertTrue(
                    run_tls_job(
                        self.worker, self.alpha.organization_id, job, self.socket
                    )
                )
                result = self.read(client, headers, job)
                self.assertEqual(result["status"], "completed")
                attempt = result["attempt"]
                assert isinstance(attempt, dict)
                evidence = attempt["evidence"]
                self.assertEqual(evidence["outcome"], "inconclusive")
                self.assertEqual(evidence["reason"], reason)
                self.assertEqual(evidence["profile_capability"], "unknown")
                self.assertEqual(evidence["key_establishment"], "unknown")
                self.assertIsNone(evidence["negotiation"])

    def test_dns_rejects_changed_extra_prohibited_and_missing_addresses_before_dial(
        self,
    ) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        for name, reason in (
            ("changed", "scope_mismatch"),
            ("extra", "scope_mismatch"),
            ("prohibited", "address_policy"),
            ("ipv6", "address_policy"),
            ("missing", "resolution_unavailable"),
        ):
            with self.subTest(name=name):
                job = self.enqueue(
                    client,
                    headers,
                    self.fixture_scope(client, headers, self.alpha, name + ".test"),
                )
                self.assertTrue(
                    run_tls_job(
                        self.worker, self.alpha.organization_id, job, self.socket
                    )
                )
                self.assert_terminal(
                    client, headers, job, status="blocked", failure=reason
                )
                self.assertFalse((self.lab / f"{name}.accepted").exists())

    def test_trust_and_hostname_errors_produce_independent_evidence(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        for name, trust, identity in (
            ("wrong-ca", "failed", "verified"),
            ("wrong-name", "verified", "failed"),
        ):
            with self.subTest(name=name):
                job = self.enqueue(
                    client,
                    headers,
                    self.fixture_scope(client, headers, self.alpha, name + ".test"),
                )
                self.assertTrue(
                    run_tls_job(
                        self.worker, self.alpha.organization_id, job, self.socket
                    )
                )
                result = self.read(client, headers, job)
                self.assertEqual(result["status"], "completed")
                attempt = result["attempt"]
                assert isinstance(attempt, dict)
                evidence = attempt["evidence"]
                self.assertEqual(evidence["outcome"], "inconclusive")
                self.assertEqual(evidence["reason"], "certificate_verification_failed")
                self.assertEqual(evidence["certificate_trust"], trust)
                self.assertEqual(evidence["server_identity"], identity)
                self.assertIsNone(evidence["negotiation"])

    def test_revocation_at_the_dial_gate_keeps_the_listener_uncontacted(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        scope = self.fixture_scope(client, headers, self.alpha, "guard.test")
        job = self.enqueue(client, headers, scope)
        waiting = self.enqueue(client, headers, scope)

        def revoked_before_socket(
            socket_path: Path,
            request: dict[str, object],
            authorize_dial: Callable[[], AbstractContextManager[TLSDenial | None]],
        ) -> TLSResult:
            self.revoke(client, headers, scope)
            return execute_isolated_tls(socket_path, request, authorize_dial)

        with patch(
            "app.tls_worker.execute_isolated_tls", side_effect=revoked_before_socket
        ) as execute:
            self.assertTrue(
                run_tls_job(self.worker, self.alpha.organization_id, job, self.socket)
            )
            execute.assert_called_once()
        self.assertTrue(
            run_tls_job(self.worker, self.alpha.organization_id, waiting, self.socket)
        )
        for attempt in (job, waiting):
            self.assert_terminal(
                client,
                headers,
                attempt,
                status="blocked",
                failure="authorization_inactive",
            )
        self.assertFalse((self.lab / "guard.accepted").exists())

    def test_revocation_during_live_handshake_prevents_publication(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        scope = self.fixture_scope(client, headers, self.alpha, "during.test")
        job = self.enqueue(client, headers, scope)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(
                run_tls_job, self.worker, self.alpha.organization_id, job, self.socket
            )
            accepted = self.lab / "during.accepted"
            end = time.monotonic() + 1.5
            while (
                not accepted.exists() and time.monotonic() < end and not pending.done()
            ):
                time.sleep(0.02)
            self.assertTrue(
                accepted.exists(),
                "the synthetic listener never received the approved TCP connection",
            )
            self.revoke(client, headers, scope)
            self.assertTrue(pending.result(timeout=5))
        self.assert_terminal(
            client, headers, job, status="blocked", failure="authorization_inactive"
        )

    def test_expired_grant_and_unavailable_executor_have_safe_outcomes(self) -> None:
        client, headers = self.signed_in(organization_id=self.alpha.organization_id)
        scope = self.fixture_scope(client, headers, self.alpha, "guard.test")
        expired, unavailable = (self.enqueue(client, headers, scope) for _ in range(2))
        self.assertTrue(
            run_tls_job(
                self.worker,
                self.alpha.organization_id,
                unavailable,
                self.lab / "absent.sock",
            )
        )
        self.assert_terminal(
            client,
            headers,
            unavailable,
            status="failed",
            failure="tls_executor_unavailable",
        )
        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.authorizations SET granted_at = now() - interval '2 minutes',
                    expires_at = now() - interval '1 minute' WHERE organization_id = :org AND id = :authorization_id
            """),
                {**scope, "org": self.alpha.organization_id},
            )
        self.assertTrue(
            run_tls_job(self.worker, self.alpha.organization_id, expired, self.socket)
        )
        self.assert_terminal(
            client, headers, expired, status="blocked", failure="authorization_inactive"
        )
        self.assertFalse((self.lab / "guard.accepted").exists())

    def test_expired_dial_permit_is_rejected_inside_the_isolated_process(self) -> None:
        now = datetime.now(UTC)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(3.0)
            connection.connect(str(self.socket))
            request = {
                "host": "guard.test",
                "port": self.manifest["targets"]["guard.test"],
                "address": "127.0.0.1",
                "profile_id": PROFILE,
                "trust_bundle_id": self.manifest["trust_bundle_id"],
                "authorization_expires_at": (now + timedelta(minutes=1)).isoformat(),
                "dial_permit_expires_at": (now - timedelta(seconds=1)).isoformat(),
            }
            connection.sendall(json.dumps(request).encode("ascii") + b"\n")
            with connection.makefile("rb") as stream:
                self.assertEqual(
                    read_message(stream),
                    {"state": "blocked", "reason": "authorization_inactive"},
                )
        self.assertFalse((self.lab / "guard.accepted").exists())
