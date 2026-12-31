"""KòbòGuard URL origin validation and hand-off config tests (unified from link-koboguard)."""

import pytest
from fastapi.testclient import TestClient

from oranfe.api.app import create_app
from oranfe.config.settings import config, safe_https_origin


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("https://koboguard.vercel.app", "https://koboguard.vercel.app"),
        ("https://KoboGuard.Vercel.App/some/path?q=1", "https://koboguard.vercel.app"),
        ("https://example.com:8443/x", "https://example.com:8443"),
        ("", ""),
        ("   ", ""),
        ("http://koboguard.vercel.app", ""),
        ("javascript:alert(1)", ""),
        ("//koboguard.vercel.app", ""),
        ("https://user:pw@koboguard.vercel.app", ""),
        ('https://evil.example/"onmouseover="x', ""),
        ("https://exa mple.com", ""),
        ("not a url", ""),
    ],
)
def test_safe_https_origin(raw, expected):
    assert safe_https_origin(raw) == expected


def test_public_config_exposes_or_disables_koboguard_url(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "koboguard_url", "https://koboguard.vercel.app")
    with TestClient(create_app(db_path=":memory:")) as c:
        assert c.get("/api/v1/config/public").json()["data"]["koboguard_url"] == "https://koboguard.vercel.app"

    monkeypatch.setitem(config.config["platform"], "koboguard_url", "")
    with TestClient(create_app(db_path=":memory:")) as c:
        assert c.get("/api/v1/config/public").json()["data"]["koboguard_url"] == ""


def test_env_can_override_or_disable_koboguard_url(monkeypatch):
    from oranfe.config.settings import Config

    monkeypatch.delenv("ORANFE_KOBOGUARD_URL", raising=False)
    monkeypatch.delenv("KOBOGUARD_APP_URL", raising=False)
    assert Config().get("platform.koboguard_url") == "https://koboguard.vercel.app"

    monkeypatch.setenv("ORANFE_KOBOGUARD_URL", "https://kobo.example.org")
    assert Config().get("platform.koboguard_url") == "https://kobo.example.org"

    monkeypatch.setenv("ORANFE_KOBOGUARD_URL", "")
    assert Config().get("platform.koboguard_url") == ""

    monkeypatch.setenv("ORANFE_KOBOGUARD_URL", "javascript:alert(1)")
    assert Config().get("platform.koboguard_url") == ""
