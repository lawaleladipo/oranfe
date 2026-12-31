"""A scan whose data sources could not be reached must say so, not look clean."""

import time
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from oranfe.api.app import create_app
from oranfe.modules.source_health import collect_source_health, incomplete_message


def _blocked_summary():
    return {
        "domain": "moniepoint.com",
        "threat_feeds": {
            "hudson_rock": {"provider": "hudson_rock", "status": "degraded"},
            "ransomware_live": {"provider": "ransomware_live", "status": "degraded", "victims": []},
            "alienvault_otx": {"provider": "alienvault_otx", "status": "degraded"},
            "virustotal": {"status": "not_configured"},
        },
        "rdap": {"status": "degraded"},
        "certificate_transparency": {"status": "degraded"},
        "http_security": {"status": "ok"},
        "dns_records": {"A": [], "MX": [], "LOOKUP_ERRORS": ["TXT", "DMARC"]},
        "email_security": {"unverified": ["TXT", "DMARC"]},
    }


def test_blocked_sources_are_listed_with_readable_names():
    health = collect_source_health(_blocked_summary())
    assert health["unavailable"] == sorted(
        [
            "AlienVault OTX",
            "Certificate transparency (crt.sh)",
            "DNS",
            "Domain registry (RDAP)",
            "Hudson Rock",
            "ransomware.live",
        ]
    )
    assert health["checked"] == 1  # only the website-header check answered
    assert health["total"] == health["checked"] + len(health["unavailable"])


def test_not_configured_and_clean_answers_are_not_failures():
    summary = {
        "threat_feeds": {
            "hudson_rock": {"status": "clean"},
            "abusech_urlhaus": {"status": "clean"},
            "virustotal": {"status": "not_configured"},
            "securitytrails": {"status": "skipped"},
        },
        "rdap": {"status": "not_found"},  # a real answer: the registry has no record
        "dns_records": {"A": ["192.0.2.1"], "LOOKUP_ERRORS": []},
    }
    health = collect_source_health(summary)
    assert health["unavailable"] == []
    assert health["checked"] >= 4


def test_collector_errors_count_as_unavailable():
    health = collect_source_health({"email_error": "boom", "username_feeds_error": "timeout"})
    assert health["unavailable"] == ["email", "username feeds"]


def test_message_names_sources_and_refuses_to_imply_clean():
    msg = incomplete_message(collect_source_health(_blocked_summary()))
    assert "6 of 7" in msg
    assert "Hudson Rock" in msg
    assert "does not mean you are clear" in msg


def test_scan_records_health_and_warns_in_the_analysis():
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        orch = app.state.runtime.orchestrator
        with patch.object(orch, "_run_organization", new=AsyncMock(return_value=(_blocked_summary(), []))):
            r = client.post("/api/v1/scans", json={"scan_type": "organization", "target": "moniepoint.com"})
            assert r.status_code == 202
            jid = r.json()["data"]["job"]["id"]
            for _ in range(40):
                data = client.get(f"/api/v1/scans/{jid}").json()["data"]
                if data["job"]["status"] in ("completed", "failed"):
                    break
                time.sleep(0.25)
    job = data["job"]
    assert job["status"] == "completed"
    health = job["summary"]["source_health"]
    assert "Hudson Rock" in health["unavailable"] and len(health["unavailable"]) == 6
    assert job["ai_analysis"]["source_health"]["unavailable"] == health["unavailable"]
    assert job["ai_analysis"]["uncertainties"][0].startswith("Incomplete result: 6 of 7")


def test_healthy_scan_has_no_warning():
    app = create_app(db_path=":memory:")
    ok = {"threat_feeds": {"hudson_rock": {"status": "clean"}}, "rdap": {"status": "ok"}}
    with TestClient(app) as client:
        orch = app.state.runtime.orchestrator
        with patch.object(orch, "_run_organization", new=AsyncMock(return_value=(ok, []))):
            r = client.post("/api/v1/scans", json={"scan_type": "organization", "target": "acme.com"})
            jid = r.json()["data"]["job"]["id"]
            for _ in range(40):
                data = client.get(f"/api/v1/scans/{jid}").json()["data"]
                if data["job"]["status"] == "completed":
                    break
                time.sleep(0.25)
    assert data["job"]["summary"]["source_health"]["unavailable"] == []
    assert "source_health" not in data["job"]["ai_analysis"]
    assert not any(u.startswith("Incomplete result") for u in data["job"]["ai_analysis"]["uncertainties"])


def test_page_has_the_warning_element():
    with TestClient(create_app(db_path=":memory:")) as c:
        assert 'id="scan-warning"' in c.get("/").text


def test_abusech_401_without_key_is_not_configured_not_unavailable():
    import asyncio
    from unittest.mock import MagicMock
    from oranfe.modules.threat_feeds import ThreatFeedsEngine

    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.post.return_value = mock_resp

    engine = ThreatFeedsEngine()
    engine.abusech_key = ""
    with patch("oranfe.modules.threat_feeds.httpx.AsyncClient", return_value=mock_client):
        urlh = asyncio.run(engine.query_abusech_urlhaus("example.com", "host"))
        tf = asyncio.run(engine.query_abusech_threatfox("example.com"))

    assert urlh["status"] == "not_configured"
    assert tf["status"] == "not_configured"
    health = collect_source_health({"threat_feeds": {"abusech_urlhaus": urlh, "abusech_threatfox": tf}})
    assert health["unavailable"] == []


def test_crtsh_falls_back_to_certspotter_on_503():
    import asyncio
    from unittest.mock import MagicMock
    from oranfe.modules.domain_osint import DomainOSINTCollector

    async def _fake_get(url, **kwargs):
        resp = MagicMock()
        if "crt.sh" in url:
            resp.status_code = 503
            resp.json.return_value = []
        elif "certspotter" in url:
            resp.status_code = 200
            resp.json.return_value = [{"dns_names": ["admin.acme.ng", "*.acme.ng"]}]
        else:
            resp.status_code = 500
            resp.text = "error"
        return resp

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.get.side_effect = _fake_get

    collector = DomainOSINTCollector()
    with patch("oranfe.modules.domain_osint.httpx.AsyncClient", return_value=mock_client):
        res = asyncio.run(collector.crtsh_subdomains("acme.ng"))

    assert res["status"] == "ok"
    assert res["provider"] == "certspotter_ct"
    assert "admin.acme.ng" in res["subdomains"]
    assert "admin.acme.ng" in res["sensitive_subdomains"]
    assert collect_source_health({"certificate_transparency": res})["unavailable"] == []
