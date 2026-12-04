from datetime import UTC, datetime, timedelta
from unittest import TestCase
from uuid import uuid4

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text

from app.database import Database
from app.main import create_app
from app.provision import configure_runtime, create_organization, create_user
from app.settings import Settings


class TenantAccessTests(TestCase):
    def test_roles_workspace_rotation_and_exact_scope_use_runtime_permissions(
        self,
    ) -> None:
        owner_settings = Settings.from_env()
        self.assertEqual(
            (owner_settings.db_host, owner_settings.db_name),
            ("db-test", "quantumguard_test"),
        )
        config = Config("alembic.ini")
        self.addCleanup(command.downgrade, config, "base")
        command.upgrade(config, "head")
        configure_runtime(owner_settings)
        runtime = owner_settings.model_copy(
            update={
                "db_user": "quantumguard_api",
                "db_password": SecretStr("quantumguard-runtime-local"),
            }
        )
        app = create_app(runtime)
        database = Database(owner_settings)
        self.addCleanup(database.engine.dispose)
        admin_email, viewer_email = "admin@fixture.example", "viewer@fixture.example"
        password = str(uuid4())
        with database.transaction() as session:
            admin = create_user(session, admin_email, password)
            viewer = create_user(session, viewer_email, password)
            alpha = create_organization(session, "Alpha", admin)
            beta = create_organization(session, "Beta", admin)
            session.execute(
                text("""
                INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                VALUES (:org, :user, 'viewer')
            """),
                {"org": alpha, "user": viewer},
            )

        origin = {"origin": owner_settings.browser_origin}
        login_headers = {**origin, "x-qg-login": "1"}
        prefix = "/api/v1"
        data = {
            "name": "Alpha only",
            "owner": "Fixture Team",
            "environment": "lab",
            "criticality": "high",
            "sensitivity": "internal",
            "confidentiality_until": "2035-01-01",
        }
        with (
            TestClient(app) as client,
            TestClient(create_app(runtime)) as viewer_client,
        ):
            login = client.post(
                f"{prefix}/auth/login",
                headers=login_headers,
                json={"email": admin_email, "password": password},
            )
            self.assertEqual(login.status_code, 200, login.text)
            session_info = login.json()
            self.assertEqual(session_info["active"]["organization_id"], str(alpha))
            self.assertIn("HttpOnly", login.headers["set-cookie"])
            self.assertIn("SameSite=strict", login.headers["set-cookie"])
            self.assertEqual(login.headers["cache-control"], "private, no-store")
            headers = {
                **origin,
                "x-qg-workspace": str(alpha),
                "x-qg-csrf": session_info["csrf_token"],
            }
            created = client.post(f"{prefix}/applications", headers=headers, json=data)
            self.assertEqual(created.status_code, 201, created.text)
            application_id = created.json()["id"]
            detail = f"{prefix}/applications/{application_id}"
            no_csrf = {
                key: value for key, value in headers.items() if key != "x-qg-csrf"
            }
            self.assertEqual(
                client.patch(
                    detail, headers=no_csrf, json={"name": "denied"}
                ).status_code,
                403,
            )
            foreign_origin = {**headers, "origin": "https://unrelated.example"}
            self.assertEqual(
                client.patch(
                    detail, headers=foreign_origin, json={"name": "denied"}
                ).status_code,
                403,
            )

            endpoint = client.post(
                f"{detail}/endpoints",
                headers=headers,
                json={"host": "fixture.example", "port": 443},
            )
            self.assertEqual(endpoint.status_code, 201, endpoint.text)
            grant = {
                "application_id": application_id,
                "scope": {"kind": "endpoint", "endpoint_id": endpoint.json()["id"]},
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            }
            permitted = client.post(
                f"{prefix}/authorizations", headers=headers, json=grant
            )
            self.assertEqual(permitted.status_code, 201, permitted.text)
            self.assertEqual(permitted.json()["status"], "active")
            revoke = f"{prefix}/authorizations/{permitted.json()['id']}/revoke"
            expiring = client.post(
                f"{prefix}/authorizations", headers=headers, json=grant
            )
            self.assertEqual(expiring.status_code, 201, expiring.text)
            with database.transaction() as session:
                session.execute(
                    text("""
                    UPDATE quantumguard.authorizations SET granted_at = now() - interval '2 hours',
                        expires_at = now() - interval '1 hour' WHERE id = :id
                """),
                    {"id": expiring.json()["id"]},
                )
            history = client.get(f"{detail}/authorizations", headers=headers).json()[
                "items"
            ]
            self.assertEqual(
                {entry["status"] for entry in history}, {"active", "expired"}
            )

            viewer_login = viewer_client.post(
                f"{prefix}/auth/login",
                headers=login_headers,
                json={"email": viewer_email, "password": password},
            )
            self.assertEqual(viewer_login.status_code, 200, viewer_login.text)
            viewer_headers = {**headers, "x-qg-csrf": viewer_login.json()["csrf_token"]}
            self.assertEqual(
                viewer_client.get(detail, headers=viewer_headers).status_code, 200
            )
            self.assertEqual(
                viewer_client.post(revoke, headers=viewer_headers).status_code, 403
            )
            self.assertEqual(
                client.patch(
                    f"{prefix}/memberships/{admin}",
                    headers=headers,
                    json={"role": "viewer", "active": True},
                ).status_code,
                409,
            )
            changed_role = client.patch(
                f"{prefix}/memberships/{viewer}",
                headers=headers,
                json={"role": "analyst", "active": True},
            )
            self.assertEqual(changed_role.status_code, 200, changed_role.text)
            self.assertEqual(
                viewer_client.get(f"{prefix}/auth/me").json()["active"]["role"],
                "analyst",
            )
            with database.transaction() as session:
                session.execute(
                    text("""
                    UPDATE quantumguard.sessions SET idle_until = now() - interval '1 second'
                    WHERE user_id = :user
                """),
                    {"user": viewer},
                )
            self.assertEqual(viewer_client.get(f"{prefix}/auth/me").status_code, 401)
            self.assertEqual(
                client.post(revoke, headers=headers).json()["status"], "revoked"
            )

            old_cookie = client.cookies.get("qg_session_local")
            switched = client.post(
                f"{prefix}/auth/workspace",
                headers=headers,
                json={"organization_id": str(beta)},
            )
            self.assertEqual(switched.status_code, 200, switched.text)
            self.assertEqual(switched.json()["expires_at"], session_info["expires_at"])
            self.assertNotEqual(client.cookies.get("qg_session_local"), old_cookie)
            with TestClient(create_app(runtime)) as old_session:
                old_session.cookies.set("qg_session_local", str(old_cookie))
                self.assertEqual(old_session.get(f"{prefix}/auth/me").status_code, 401)
            self.assertEqual(client.get(detail, headers=headers).status_code, 409)
            beta_headers = {
                **headers,
                "x-qg-workspace": str(beta),
                "x-qg-csrf": switched.json()["csrf_token"],
            }
            self.assertEqual(client.get(detail, headers=beta_headers).status_code, 404)
            self.assertEqual(
                client.patch(
                    detail, headers=beta_headers, json={"name": "denied"}
                ).status_code,
                404,
            )
            self.assertEqual(
                client.get(f"{prefix}/applications", headers=beta_headers).json()[
                    "items"
                ],
                [],
            )
            self.assertEqual(
                client.post(f"{prefix}/auth/logout", headers=beta_headers).status_code,
                204,
            )
            self.assertEqual(client.get(f"{prefix}/auth/me").status_code, 401)

            with app.state.database.transaction() as session:
                self.assertEqual(
                    session.scalar(
                        text("SELECT count(*) FROM quantumguard.applications")
                    ),
                    0,
                )
                self.assertIs(
                    session.scalar(
                        text(
                            "SELECT has_table_privilege(current_user, 'quantumguard.audit_events', 'UPDATE, DELETE, TRUNCATE')"
                        )
                    ),
                    False,
                )

        with database.transaction() as session:
            self.assertGreaterEqual(
                session.scalar(
                    text(
                        "SELECT count(*) FROM quantumguard.audit_events WHERE outcome = 'denied'"
                    )
                )
                or 0,
                4,
            )
            self.assertEqual(
                session.scalar(text("SELECT name FROM quantumguard.applications")),
                data["name"],
            )
