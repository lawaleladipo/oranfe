from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from oranfe.api.app import create_app
from oranfe.config.settings import config
from oranfe.core.turnstile import get_expected_hostnames, verify_turnstile_token


def test_turnstile_production_strips_localhost_from_hostnames(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "env", "production")
    monkeypatch.setitem(
        config.config["turnstile"],
        "hostnames",
        ["localhost", "127.0.0.1", "https://omni-scraper-blond.vercel.app/"],
    )
    hosts = get_expected_hostnames()
    assert "omni-scraper-blond.vercel.app" in hosts
    assert "localhost" not in hosts
    assert "127.0.0.1" not in hosts


def test_turnstile_public_sitekey_blocks_multiline_secret_leak(monkeypatch):
    from oranfe.core.turnstile import get_public_sitekey, is_turnstile_enabled, is_turnstile_misconfigured

    monkeypatch.setitem(config.config["turnstile"], "secret", "test_secret_value")
    monkeypatch.setitem(
        config.config["turnstile"],
        "site_key",
        "0x4AAAAAA_VALID_PART\u2028TURNSTILE_SECRET=0x4AAAAAA_LEAKED",
    )
    assert get_public_sitekey() == ""
    assert is_turnstile_misconfigured() is True
    assert is_turnstile_enabled() is False

    monkeypatch.setitem(config.config["turnstile"], "site_key", "0x4AAAAAAValidSitekey12345")
    assert get_public_sitekey() == "0x4AAAAAAValidSitekey12345"
    assert is_turnstile_misconfigured() is False
    assert is_turnstile_enabled() is True


def test_vercel_production_hostname_included_alongside_turnstile_hostnames(monkeypatch):
    from oranfe.config.settings import Config

    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_PROJECT_PRODUCTION_URL", "oranfe.vercel.app")
    monkeypatch.setenv("TURNSTILE_HOSTNAMES", "omni-scraper-blond.vercel.app")
    cfg = Config()
    assert "oranfe.vercel.app" in cfg.get("turnstile.hostnames")
    assert "omni-scraper-blond.vercel.app" in cfg.get("turnstile.hostnames")


def test_turnstile_siteverify_enforces_action_hostname_and_fails_closed(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "env", "production")
    monkeypatch.setitem(config.config["turnstile"], "secret", "test_secret_value")
    monkeypatch.setitem(config.config["turnstile"], "site_key", "0x4AAAAA_TEST_SITEKEY")
    monkeypatch.setitem(config.config["turnstile"], "hostnames", ["omni-scraper.vercel.app"])

    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        # Public config exposes sitekey + enabled, never secret
        cfg = client.get("/api/v1/config/public").json()["data"]
        assert cfg["turnstile_enabled"] is True
        assert cfg["turnstile_site_key"] == "0x4AAAAA_TEST_SITEKEY"
        assert "secret" not in cfg

        # Missing token -> 403 fail closed
        missing = client.post(
            "/api/v1/scans",
            json={"scan_type": "pii_scan", "target": "hello"},
        )
        assert missing.status_code == 403
        assert missing.json()["error"]["code"] == "TURNSTILE_FAILED"

        # Mismatched action -> 403
        bad_action_resp = MagicMock(status_code=200)
        bad_action_resp.json.return_value = {
            "success": True,
            "action": "wrong_action",
            "hostname": "omni-scraper.vercel.app",
        }
        with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=bad_action_resp)):
            bad = client.post(
                "/api/v1/scans",
                headers={"X-Turnstile-Token": "valid-looking-token"},
                json={"scan_type": "pii_scan", "target": "hello"},
            )
            assert bad.status_code == 403

        # Valid success + action + hostname -> passes through!
        good_resp = MagicMock(status_code=200)
        good_resp.json.return_value = {
            "success": True,
            "action": "run_scan",
            "hostname": "omni-scraper.vercel.app",
        }
        with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=good_resp)):
            ok = client.post(
                "/api/v1/scans",
                headers={"X-Turnstile-Token": "fresh-real-token"},
                json={"scan_type": "pii_scan", "target": "AKIAIOSFODNN7EXAMPLE"},
            )
            assert ok.status_code == 202

        # Network error during siteverify -> fails closed (403)
        with patch("httpx.AsyncClient.post", new=AsyncMock(side_effect=RuntimeError("timeout"))):
            err = client.post(
                "/api/v1/scans",
                headers={"X-Turnstile-Token": "token"},
                json={"scan_type": "pii_scan", "target": "hello"},
            )
            assert err.status_code == 403


def test_serverless_mode_completes_scan_inline_for_vercel(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "serverless", True)
    monkeypatch.setitem(config.config["turnstile"], "secret", "")
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/scans",
            json={"scan_type": "pii_scan", "target": "AWS=AKIAIOSFODNN7EXAMPLE"},
        )
        assert resp.status_code == 202
        data = resp.json()["data"]
        assert data["job"]["status"] == "completed"
        assert data["job"]["risk_score"] >= 30
        assert len(data["findings"]) >= 1
        assert verify_turnstile_token is not None


def test_vercel_asgi_path_restore_handles_root_api_static_and_query_params():
    """Simulates Vercel rewriting / and /(.*) -> /api/index?__omni_path=..."""
    from api.index import VercelPathRestoreASGI

    wrapped = VercelPathRestoreASGI(create_app(db_path=":memory:"))
    with TestClient(wrapped) as client:
        # 1. Bare /api/index and /api/index/ map cleanly to home HTML
        bare = client.get("/api/index")
        assert bare.status_code == 200
        assert "Know what leaked before attackers do" in bare.text

        bare_slash = client.get("/api/index/")
        assert bare_slash.status_code == 200
        assert "Oranfe" in bare_slash.text

        prefixed = client.get("/api/index/api/health")
        assert prefixed.status_code == 200
        assert prefixed.json()["ok"] is True

        # 2. Rewritten root /
        root = client.get("/api/index?__omni_path=/")
        assert root.status_code == 200
        assert "Oranfe" in root.text

        # 3. Rewritten API route
        health = client.get("/api/index?__omni_path=/api/health")
        assert health.status_code == 200
        assert health.json()["ok"] is True

        # 4. Rewritten static SVG logo
        logo = client.get("/api/index?__omni_path=/static/logo.svg")
        assert logo.status_code == 200
        assert "<svg" in logo.text

        # 5. Rewritten API route preserving extra query params
        scans = client.get("/api/index?__omni_path=/api/v1/scans&limit=5")
        assert scans.status_code == 200
        assert scans.json()["meta"]["limit"] == 5


def test_api_index_exports_genuine_fastapi_app_and_restores_vercel_paths():
    """Vercel's FastAPI runtime preset expects a genuine FastAPI `app` instance in api/index.py."""
    from fastapi import FastAPI
    from api.index import app as vercel_app

    assert isinstance(vercel_app, FastAPI)
    with TestClient(vercel_app) as client:
        for route in ("/", "/api", "/api/", "/api/index", "/api/index/", "/api/index?__omni_path=/"):
            r = client.get(route)
            assert r.status_code == 200, f"Failed on {route}: {r.status_code} {r.text[:120]}"
            assert "Know what" in r.text
        h = client.get("/api/index?__omni_path=/api/health")
        assert h.status_code == 200
        assert h.json()["ok"] is True
        logo = client.get("/api/index?__omni_path=/static/logo.svg")
        assert logo.status_code == 200
        assert "<svg" in logo.text
