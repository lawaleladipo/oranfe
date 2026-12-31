"""Regression tests for correctness bugs found in the production-readiness review."""

import asyncio
import json
import time
from unittest.mock import AsyncMock, patch

import dns.exception
import dns.resolver
from fastapi.testclient import TestClient

from oranfe.api.app import create_app
from oranfe.core.resilience import UpstreamError
from oranfe.modules import domain_osint
from oranfe.modules.domain_osint import _resolve_dns_sync, grade_email_security
from oranfe.modules.password_exposure import PasswordExposureChecker
from oranfe.modules.threat_feeds import (
    ThreatFeedsEngine,
    classify_ransomware_victims,
    is_reserved_test_domain,
    otx_severity,
    ransomware_finding_attrs,
)


# --- 1. DNS lookup failures must not be reported as "missing" records ---------------------------


class _FakeResolver:
    def __init__(self, behaviour):
        self.behaviour = behaviour

    def resolve(self, host, rtype):
        return self.behaviour(host, rtype)


def _txt(*values):
    class R:
        def __init__(self, v):
            self.strings = [v.encode()]

    return [R(v) for v in values]


def _records_with(behaviour):
    with patch.object(domain_osint, "build_dns_resolver", return_value=_FakeResolver(behaviour)):
        return _resolve_dns_sync("acme.com", 1.0)


def test_dns_timeout_is_unverified_not_missing():
    def behaviour(host, rtype):
        raise dns.exception.Timeout()

    records = _records_with(behaviour)
    assert {"TXT", "DMARC", "CAA", "MTA_STS", "DKIM"} <= set(records["LOOKUP_ERRORS"])
    graded = grade_email_security(records)
    text = " ".join(i["issue"] for i in graded["issues"])
    assert "Missing SPF" not in text and "Missing DMARC" not in text
    assert "SPF could not be verified" in text and "DMARC could not be verified" in text
    assert graded["score"] == 100  # nothing was deducted for things we could not check
    assert "TXT" in graded["unverified"]


def test_authoritative_absence_is_still_reported_missing():
    def behaviour(host, rtype):
        raise dns.resolver.NXDOMAIN()

    records = _records_with(behaviour)
    assert records["LOOKUP_ERRORS"] == []
    text = " ".join(i["issue"] for i in grade_email_security(records)["issues"])
    assert "Missing SPF" in text and "Missing DMARC" in text


def test_present_records_grade_clean_even_if_other_lookup_times_out():
    def behaviour(host, rtype):
        if rtype == "TXT" and host == "acme.com":
            return _txt("v=spf1 -all")
        if host == "_dmarc.acme.com":
            return _txt("v=DMARC1;p=reject")
        raise dns.exception.Timeout()

    graded = grade_email_security(_records_with(behaviour))
    text = " ".join(i["issue"] for i in graded["issues"])
    assert "SPF" not in text and "DMARC" not in text


# --- 2. Ransomware / OTX false positives --------------------------------------------------------


def test_reserved_test_domains_detected():
    for d in ("example.com", "www.example.org", "foo.example.net", "app.test", "x.invalid", "a.example"):
        assert is_reserved_test_domain(d), d
    for d in ("acme.com", "examples.com", "myexample.com"):
        assert not is_reserved_test_domain(d), d


def test_ransomware_substring_hits_are_dropped_and_matches_classified():
    items = [
        {"victim": "Examplewood Holdings", "website": "examplewood.co.uk", "group": "lockbit3"},
        {"victim": "Acme Logistics", "website": "https://www.acme.com/", "group": "akira"},
        {"victim": "Acme Foods", "website": "acmefoods.io", "group": "play"},
        {"victim": "Unrelated Ltd", "website": "unrelated.com"},
        {"victim": "Big Acmeville Corp", "website": "acmeville.com"},
    ]
    out = classify_ransomware_victims(items, "acme.com", "acme")
    by_name = {v["victim"]: v["match_type"] for v in out}
    assert by_name == {"Acme Logistics": "domain", "Acme Foods": "name"}


def test_ransomware_severity_depends_on_match_quality():
    domain = ransomware_finding_attrs([{"match_type": "domain"}])
    name_only = ransomware_finding_attrs([{"match_type": "name"}])
    assert domain["severity"] == "critical" and domain["confidence"] == "probable"
    assert name_only["severity"] == "medium" and name_only["confidence"] == "possible"


def test_reserved_domain_skips_ransomware_and_otx_lookups_without_network():
    engine = ThreatFeedsEngine()
    rl = asyncio.run(engine.query_ransomware_live("example.com"))
    otx = asyncio.run(engine.query_alienvault_otx("example.com", "domain"))
    assert rl["status"] == "skipped" and rl["victims"] == []
    assert otx["status"] == "skipped" and otx["pulse_count"] == 0


def test_otx_pulse_volume_alone_is_never_high():
    assert otx_severity(500, 0) == "medium"
    assert otx_severity(3, 0) == "low"
    assert otx_severity(3, -2) == "high"


# --- 3. Pasted secrets must never be persisted --------------------------------------------------

SECRET_TEXT = "card 4111 1111 1111 1111 key AKIAIOSFODNN7EXAMPLE password=hunter2hunter2"


def test_pasted_text_is_not_stored_or_echoed():
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        r = client.post("/api/v1/scans", json={"scan_type": "pii_scan", "target": SECRET_TEXT})
        assert r.status_code == 202
        job = r.json()["data"]["job"]
        assert "4111" not in job["target"] and "AKIA" not in job["target"]
        assert job["target"].startswith("[pasted text")

        status = None
        for _ in range(30):
            data = client.get(f"/api/v1/scans/{job['id']}").json()["data"]
            status = data["job"]["status"]
            if status in ("completed", "failed"):
                break
            time.sleep(0.3)
        assert status == "completed"
        # findings must still be detected (content reached the collector in memory)...
        assert len(data["findings"]) >= 1
        # ...but no raw secret may appear anywhere a user or an export can read it
        blob = json.dumps(data) + client.get(f"/api/v1/scans/{job['id']}/export?format=markdown").text
        blob += client.get(f"/api/v1/scans/{job['id']}/export?format=json").text
        blob += json.dumps(client.get("/api/v1/scans").json())
        for raw in ("4111 1111 1111 1111", "AKIAIOSFODNN7EXAMPLE", "hunter2hunter2"):
            assert raw not in blob, raw


# --- 4. Upstream failures are 503, not "unexpected server error" --------------------------------


def test_upstream_failure_returns_503_with_retry_after():
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        with patch.object(
            PasswordExposureChecker,
            "fetch_range_prefix",
            new=AsyncMock(side_effect=UpstreamError("Pwned Passwords API returned HTTP 403")),
        ):
            r = client.post("/api/v1/tools/password-check", json={"sha1_prefix": "5BAA6"})
    assert r.status_code == 503
    body = r.json()
    assert body["error"]["code"] == "UPSTREAM_UNAVAILABLE"
    assert "403" not in body["error"]["message"]  # internal detail is not leaked
    assert r.headers["Retry-After"] == "30"


def test_genuine_bugs_still_return_500():
    app = create_app(db_path=":memory:")
    with TestClient(app, raise_server_exceptions=False) as client:
        with patch.object(
            PasswordExposureChecker,
            "fetch_range_prefix",
            new=AsyncMock(side_effect=KeyError("boom")),
        ):
            r = client.post("/api/v1/tools/password-check", json={"sha1_prefix": "5BAA6"})
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "INTERNAL_ERROR"
