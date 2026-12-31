"""Named compromised accounts for a domain: keyed sources only, masked until the domain is verified."""

import asyncio

import httpx

from oranfe.config.settings import config
from oranfe.modules.domain_identities import (
    DomainIdentityCollector,
    mask_name,
    merge_identities,
    present_identities,
)


def _collector(handler):
    return DomainIdentityCollector(client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def _set(monkeypatch, **values):
    real_get = config.get

    def fake(key, default=None):
        return values.get(key, real_get(key, default) if key not in values else values[key])

    monkeypatch.setattr(config, "get", fake)


def test_no_keys_means_no_network_calls(monkeypatch):
    _set(monkeypatch, **{"hibp.api_key": "", "feeds.dehashed_api_key": "", "feeds.leakcheck_api_key": ""})
    calls = []

    def handler(request):
        calls.append(request.url)
        return httpx.Response(200, json={})

    res = asyncio.run(_collector(handler).collect("example.com"))
    assert calls == []
    assert res["identities"] == []
    assert {s["status"] for s in res["sources"].values()} == {"not_configured"}


def test_dehashed_v2_lists_people_sites_and_never_passwords(monkeypatch):
    _set(monkeypatch, **{"hibp.api_key": "", "feeds.dehashed_api_key": "k", "feeds.leakcheck_api_key": ""})

    def handler(request):
        assert request.url.host == "api.dehashed.com"
        return httpx.Response(
            200,
            json={
                "entries": [
                    {
                        "email": ["ada@example.com"],
                        "name": ["Ada Lovelace"],
                        "database_name": ["Stealer Logs 2025"],
                        "url": ["https://cloud.example.com"],
                        "password": ["hunter2"],
                    },
                    {"email": ["someone@other.org"], "database_name": ["x"]},
                ]
            },
        )

    res = asyncio.run(_collector(handler).collect("example.com"))
    assert [i["email"] for i in res["identities"]] == ["ada@example.com"]

    masked = present_identities(res["identities"], reveal=False)[0]
    assert masked["email"] != "ada@example.com" and masked["name"] == "A*** L***"
    assert masked["websites"] == ["https://cloud.example.com"]
    full = present_identities(res["identities"], reveal=True)[0]
    assert full["email"] == "ada@example.com" and full["name"] == "Ada Lovelace"
    assert "hunter2" not in repr([masked, full])
    assert full["password_exposed"] is True


def test_hibp_domain_403_is_reported_as_unverified_domain(monkeypatch):
    _set(monkeypatch, **{"hibp.api_key": "k", "feeds.dehashed_api_key": "", "feeds.leakcheck_api_key": ""})
    res = asyncio.run(_collector(lambda r: httpx.Response(403)).collect("example.com"))
    assert res["sources"]["hibp_domain"]["reason"] == "domain_not_verified_in_hibp_account"


def test_hibp_domain_maps_aliases_to_addresses(monkeypatch):
    _set(monkeypatch, **{"hibp.api_key": "k", "feeds.dehashed_api_key": "", "feeds.leakcheck_api_key": ""})
    res = asyncio.run(
        _collector(lambda r: httpx.Response(200, json={"ada": ["Adobe"], "bob": ["LinkedIn"]})).collect("example.com")
    )
    assert [i["email"] for i in res["identities"]] == ["ada@example.com", "bob@example.com"]
    assert res["identities"][0]["sources"] == ["Adobe"]


def test_merge_dedupes_and_filters_foreign_domains():
    rows = [
        {"email": "A@example.com", "sources": ["x"], "providers": ["dehashed"]},
        {"email": "a@example.com", "sources": ["y"], "providers": ["leakcheck"], "name": "Ada"},
        {"email": "z@elsewhere.com", "sources": [], "providers": ["dehashed"]},
    ]
    merged = merge_identities(rows, "example.com")
    assert len(merged) == 1
    assert merged[0]["sources"] == ["x", "y"] and merged[0]["name"] == "Ada"


def test_mask_name():
    assert mask_name("Ada Lovelace") == "A*** L***"
