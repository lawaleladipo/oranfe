"""UI shell, SEO absolute-URL and caching behaviour."""

import re

from fastapi.testclient import TestClient

from oranfe.api.app import create_app
from oranfe.config.settings import config

BASE = "https://oranfe.example"


def _client():
    return TestClient(create_app(db_path=":memory:"))


def test_absolute_urls_when_public_url_configured(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "public_url", BASE)
    with _client() as c:
        home = c.get("/").text
        assert "%%ORIGIN%%" not in home
        assert f'rel="canonical" href="{BASE}/"' in home
        assert f'content="{BASE}/static/og-image.png"' in home
        assert f"Sitemap: {BASE}/sitemap.xml" in c.get("/robots.txt").text
        locs = re.findall(r"<loc>([^<]+)</loc>", c.get("/sitemap.xml").text)
        assert locs and all(loc.startswith(BASE) for loc in locs)


def test_public_url_is_never_taken_from_request_headers(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "public_url", "")
    with _client() as c:
        home = c.get("/", headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"}).text
        assert "evil.example" not in home
        assert "%%ORIGIN%%" not in home


def test_static_assets_are_cacheable_but_pages_and_api_follow_their_own_rules():
    with _client() as c:
        css = c.get("/static/styles.css?v=2")
        assert css.status_code == 200
        assert "max-age=3600" in css.headers["Cache-Control"]
        assert c.get("/api/health").headers["Cache-Control"] == "no-store"
        assert c.get("/static/nope.css").status_code == 404


def test_home_page_is_a_lean_shell():
    with _client() as c:
        html = c.get("/").text
    # no leftovers from the removed panels / tabs
    for gone in ("bento-kpis", "form-crawl-scan", "form-webhook-test", 'role="tablist"', "kpi-p95"):
        assert gone not in html, gone
    # tools are native, exclusive accordions; the theme script is external (CSP forbids inline scripts)
    assert html.count('<details name="tool"') == 7
    assert '<script src="/static/theme.js' in html
    assert "<script>" not in html
    # every id the client script depends on is present
    js = open(__import__("oranfe.api.app", fromlist=["STATIC_DIR"]).STATIC_DIR / "app.js", encoding="utf-8").read()
    wanted = set(re.findall(r'getElementById\("([^"]+)"\)', js))
    present = set(re.findall(r'id="([^"]+)"', html))
    dynamic = {"btn-reload-scans"}  # present, listed for clarity
    missing = wanted - present - dynamic
    assert not missing, f"app.js references ids missing from index.html: {sorted(missing)}"
