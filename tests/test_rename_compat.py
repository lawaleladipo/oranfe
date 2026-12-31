"""Backward-compatibility tests for the Omni-Scraper -> Oranfe rename."""

import os
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from oranfe.api.app import LEGACY_ANON_WORKSPACE_COOKIE, ANON_WORKSPACE_COOKIE, create_app
from oranfe.config.settings import Config
from oranfe.core import security
from oranfe.core.security import (
    create_anon_workspace_cookie,
    generate_api_key,
    scrub_sensitive_text,
    verify_domain_txt,
)


def test_legacy_omni_env_vars_are_mapped(monkeypatch):
    monkeypatch.delenv("ORANFE_RATE_LIMIT_BURST", raising=False)
    monkeypatch.setenv("OMNI_RATE_LIMIT_BURST", "7")
    cfg = Config()
    assert os.environ["ORANFE_RATE_LIMIT_BURST"] == "7"
    assert cfg.get("resilience.rate_limit_burst") == 7


def test_new_env_var_wins_over_legacy(monkeypatch):
    monkeypatch.setenv("ORANFE_RATE_LIMIT_BURST", "9")
    monkeypatch.setenv("OMNI_RATE_LIMIT_BURST", "7")
    assert Config().get("resilience.rate_limit_burst") == 9


def test_legacy_cookie_accepted_and_reissued_under_new_name():
    ws_id, cookie_val = create_anon_workspace_cookie()
    with TestClient(create_app(db_path=":memory:")) as client:
        client.cookies.set(LEGACY_ANON_WORKSPACE_COOKIE, cookie_val)
        me = client.get("/api/v1/auth/me")
        assert me.json()["data"]["org_id"] == ws_id
        assert client.cookies.get(ANON_WORKSPACE_COOKIE) == cookie_val


def test_new_keys_use_oranfe_prefix_and_legacy_keys_are_scrubbed():
    raw, _, _ = generate_api_key()
    assert raw.startswith("oranfe_live_")
    assert "[REDACTED_ORANFE_KEY]" in scrub_sensitive_text(raw)
    assert "[REDACTED_ORANFE_KEY]" in scrub_sensitive_text("omni_live_" + "a" * 48)


def test_legacy_txt_host_still_verifies():
    token = "omni-scraper-verify=abc123"

    def fake_resolve(self, host, rtype):
        if host == "_omni-verify.example.com":
            return [SimpleNamespace(strings=[token.encode()])]
        raise Exception("NXDOMAIN")

    with patch.object(security.dns.resolver.Resolver, "resolve", fake_resolve):
        ok, detail = verify_domain_txt("example.com", token)
    assert ok is True
    assert "_omni-verify.example.com" in detail
