"""Regression tests for P0 production-readiness fixes."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from omni_scraper.api import app as app_module
from omni_scraper.api.app import create_app


def _client():
    return TestClient(create_app(db_path=":memory:"))


def _register(client, email="admin@example.com"):
    r = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "full_name": "Admin User",
            "password": "CorrectHorse!9",
            "org_name": "TestCo",
        },
    )
    assert r.status_code == 201
    return {"Authorization": f"Bearer {r.json()['data']['access_token']}"}


def test_analyst_key_cannot_mint_admin_key():
    with _client() as client:
        admin = _register(client)
        r = client.post(
            "/api/v1/auth/api-keys", json={"name": "analyst", "role": "org_analyst"}, headers=admin
        )
        assert r.status_code == 201
        analyst = {"X-API-Key": r.json()["data"]["api_key"]}

        esc = client.post(
            "/api/v1/auth/api-keys", json={"name": "escalate", "role": "org_admin"}, headers=analyst
        )
        assert esc.status_code == 403
        same = client.post(
            "/api/v1/auth/api-keys", json={"name": "same", "role": "org_analyst"}, headers=analyst
        )
        assert same.status_code == 403


def test_admin_can_still_create_keys():
    with _client() as client:
        admin = _register(client)
        r = client.post(
            "/api/v1/auth/api-keys", json={"name": "adm", "role": "org_admin"}, headers=admin
        )
        assert r.status_code == 201


def test_rate_limit_not_bypassed_by_rotating_api_key_header():
    with _client() as client:
        codes = [
            client.get("/api/v1/config/public", headers={"X-API-Key": f"{i:012d}"}).status_code
            for i in range(60)
        ]
        assert 429 in codes


def test_docs_disabled_in_production_enabled_in_development():
    real_get = app_module.config.get

    def prod(key, default=None):
        return "production" if key == "platform.env" else real_get(key, default)

    with patch.object(app_module.config, "get", side_effect=prod):
        with TestClient(create_app(db_path=":memory:")) as client:
            for path in ("/docs", "/redoc", "/openapi.json"):
                assert client.get(path).status_code == 404

    with _client() as client:
        assert client.get("/openapi.json").status_code == 200


def test_head_supported_and_api_is_no_store():
    with _client() as client:
        for path in ("/", "/api/health"):
            r = client.head(path)
            assert r.status_code == 200
            assert r.content == b""
        assert client.get("/api/health").headers["Cache-Control"] == "no-store"
