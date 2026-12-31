"""Tests for KòbòGuard ecosystem bridge, phone APIs, Nigerian email posture report, APK analyser, and crypto triage."""

import asyncio
import io
import struct
from unittest.mock import AsyncMock, patch
import zipfile

from fastapi.testclient import TestClient
import pytest

from oranfe.api.app import create_app
from oranfe.config.settings import config
from oranfe.core.storage import Storage
from oranfe.modules.email_posture_report import NigerianEmailPostureReport
from oranfe.modules.identity_osint import analyze_file_metadata
from oranfe.modules.koboguard_bridge import (
    KOBOGUARD_NIGERIAN_INSTITUTIONS,
    CryptoWalletInspector,
    KoboGuardTelegramNotifier,
    classify_crypto_address,
)
from oranfe.modules.leak_intelligence import LeakIntelligenceEngine


def _build_minimal_axml(strings):
    """Build a valid minimal Android Binary XML (AXML) buffer with a UTF-8 StringPool chunk."""
    encoded = []
    for s in strings:
        b = s.encode("utf-8")
        encoded.append(bytes([len(s), len(b)]) + b + b"\x00")
    offsets = []
    cur = 0
    for item in encoded:
        offsets.append(cur)
        cur += len(item)
    pool_bytes = b"".join(encoded)
    while len(pool_bytes) % 4:
        pool_bytes += b"\x00"

    sp_header_size = 28
    offsets_bytes = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = sp_header_size + len(offsets_bytes)
    sp_chunk_size = strings_start + len(pool_bytes)
    sp_header = struct.pack(
        "<HHIIIIII",
        0x0001,          # RES_STRING_POOL_TYPE
        sp_header_size,
        sp_chunk_size,
        len(strings),
        0,               # styleCount
        0x00000100,      # UTF8_FLAG
        strings_start,
        0,               # stylesStart
    )
    body = sp_header + offsets_bytes + pool_bytes
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _make_test_apk(strings, *, include_dex=True):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", _build_minimal_axml(strings))
        if include_dex:
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
        zf.writestr("META-INF/CERT.RSA", b"fake-cert-bytes")
    return buf.getvalue()


def test_info_only_phone_scan_scores_zero_and_never_claims_exposure(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "serverless", True)
    monkeypatch.setitem(config.config["turnstile"], "secret", "")
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/scans",
            json={"scan_type": "individual", "target": "08031234567"},
        )
        assert resp.status_code == 202
        data = resp.json()["data"]
        job = data["job"]
        assert job["status"] == "completed"
        assert job["risk_score"] == 0
        assert job["severity"] == "info"
        ai = job["ai_analysis"]
        assert "No breaches or active exposures were confirmed" in ai["executive_summary"]
        assert "Detected 1 exposure finding" not in ai["executive_summary"]
        assert "An adversary could chain" not in ai["attack_path_summary"]

        ev = data["findings"][0]["evidence"]
        assert ev["region"] == "NG"
        assert ev["original_carrier"] == "MTN"
        assert isinstance(ev.get("pivot_links"), list) and len(ev["pivot_links"]) == 4
        assert any("truecaller.com/search/ng/" in p["url"] for p in ev["pivot_links"])


def test_phone_exposure_correlates_koboguard_reputation_live_phone_apis_and_darkweb_leaks():
    storage = Storage(db_path=":memory:")
    storage.index_crawled_leak(
        org_id="org_public",
        url="http://leaks123456.onion/ng-dump",
        content_sha256="deadbeef",
        indicator_type="phone",
        indicator_value="08031234567",
        domain_hint="",
        snippet="08031234567 exposed in paste",
    )
    engine = LeakIntelligenceEngine(storage=storage)
    with (
        patch.object(
            engine,
            "_query_intelx",
            new=AsyncMock(return_value={"provider": "intelx", "status": "exposed", "records": [{"name": "paste.txt"}]}),
        ),
        patch.object(
            engine,
            "_query_dehashed_phone",
            new=AsyncMock(
                return_value={
                    "provider": "dehashed",
                    "status": "exposed",
                    "total": 4,
                    "databases": ["CombolistNG"],
                    "password_material_exposed": True,
                }
            ),
        ),
        patch.object(
            engine.koboguard_rep,
            "lookup",
            new=AsyncMock(
                return_value={
                    "provider": "koboguard_reputation",
                    "status": "flagged",
                    "flagged": True,
                    "advisory": "Reported in KòbòGuard across multiple recent independent submissions.",
                    "source_url": "https://koboguard.app",
                }
            ),
        ),
        patch.object(
            engine,
            "_query_twilio_lookup",
            new=AsyncMock(
                return_value={
                    "provider": "twilio_lookup_v2",
                    "status": "ok",
                    "carrier": "Airtel Nigeria (Ported)",
                    "line_type": "mobile",
                    "caller_name": "Sample Caller",
                }
            ),
        ),
        patch.object(
            engine,
            "_query_ipqs_phone",
            new=AsyncMock(
                return_value={
                    "provider": "ipqs_phone",
                    "status": "ok",
                    "carrier": "Airtel Nigeria",
                    "line_type": "mobile",
                    "recent_abuse": True,
                    "fraud_score": 90,
                }
            ),
        ),
    ):
        res = asyncio.run(engine.check_phone_exposure("08031234567", default_region="NG", redact=True))
        assert res["exposed"] is True
        collectors = {f["collector"] for f in res["findings"]}
        assert {
            "phone_osint_offline",
            "koboguard_reputation",
            "ipqs_phone",
            "crawled_leak_index",
            "intelx",
            "dehashed",
        } <= collectors
        assert res["findings"][0]["evidence"]["live_carrier"] == "Airtel Nigeria (Ported)"
        assert any("Reported in KòbòGuard" in f["title"] for f in res["findings"])


def test_pure_python_apk_permission_analyser_detects_banking_trojan_vs_benign():
    trojan_apk = _make_test_apk(
        [
            "com.fake.opay.update",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.RECEIVE_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.READ_CONTACTS",
        ]
    )
    trojan_res = analyze_file_metadata("OPay_Update_v4.apk", trojan_apk)
    assert trojan_res["mime_type"] == "application/vnd.android.package-archive"
    assert "android.permission.BIND_ACCESSIBILITY_SERVICE" in trojan_res["metadata"]["critical_permissions"]
    assert "android.permission.RECEIVE_SMS" in trojan_res["metadata"]["critical_permissions"]
    assert any(f["severity"] == "critical" and f["category"] == "apk_malware" for f in trojan_res["findings"])

    benign_apk = _make_test_apk(["com.example.calculator", "android.permission.INTERNET"])
    benign_res = analyze_file_metadata("calculator.apk", benign_apk)
    assert benign_res["metadata"]["critical_permissions"] == []
    assert any(f["severity"] == "info" and f["category"] == "apk_malware" for f in benign_res["findings"])


def test_nigerian_email_posture_report_neutral_factual_and_handles_timeouts():
    report_gen = NigerianEmailPostureReport()
    assert len(KOBOGUARD_NIGERIAN_INSTITUTIONS) >= 30

    async def _fake_dns(domain):
        if domain == "moniepoint.com":
            return {
                "records": {
                    "TXT": ["v=spf1 include:_spf.google.com -all"],
                    "DMARC": ["v=DMARC1; p=reject"],
                    "CAA": ['0 issue "letsencrypt.org"'],
                    "MTA_STS": ["v=STSv1; id=1"],
                    "LOOKUP_ERRORS": [],
                },
                "email_security": {"grade": "A", "score": 100},
            }
        return {
            "records": {"TXT": [], "DMARC": [], "CAA": [], "MTA_STS": [], "LOOKUP_ERRORS": ["TXT", "DMARC", "CAA", "MTA_STS"]},
            "email_security": {"grade": "A", "score": 100},
        }

    with patch.object(report_gen.domain_osint, "dns_and_email_posture", side_effect=_fake_dns):
        rep = asyncio.run(report_gen.generate_report(sector="Fintech", live_dns=True))
    by_dom = {r["domain"]: r for r in rep["institutions"]}
    assert by_dom["moniepoint.com"]["grade"] == "A"
    assert by_dom["moniepoint.com"]["dmarc"] == "p=reject"
    assert by_dom["moniepoint.com"]["spf"] == "strict (-all)"
    # Transient DNS timeout must report Unverified rather than penalising or faking a grade
    assert by_dom["kuda.com"]["grade"] == "Unverified"
    assert by_dom["kuda.com"]["dmarc"] == "unverified"


def test_koboguard_telegram_domain_watch_formatter_and_crypto_wallet_triage():
    notifier = KoboGuardTelegramNotifier()
    msg = notifier.format_domain_watch_message(
        {"target": "moniepoint.com", "risk_score": 85, "severity": "critical", "scan_type": "brand"},
        [{"severity": "high", "category": "brand_impersonation", "title": "Lookalike moniepoint-login.com resolves MX"}],
    )
    assert "Oranfe Domain Watch Alert" in msg
    assert "moniepoint-login.com" in msg

    assert classify_crypto_address("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")[0] == "tron"
    assert classify_crypto_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44e")[0] == "eth"
    assert classify_crypto_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")[0] == "btc"
    with pytest.raises(ValueError):
        classify_crypto_address("not-a-valid-wallet")

    storage = Storage(db_path=":memory:")
    inspector = CryptoWalletInspector(storage=storage)
    with (
        patch.object(
            inspector.threat_feeds,
            "query_abusech_threatfox",
            new=AsyncMock(return_value={"status": "malicious", "matches": 1, "iocs": [{"malware": "CryptoDrainer"}]}),
        ),
        patch.object(
            inspector,
            "_query_tronscan",
            new=AsyncMock(return_value={"status": "ok", "tx_count": 412, "red_tag": "Scam / Fraud", "public_tag": ""}),
        ),
    ):
        res = asyncio.run(inspector.inspect_wallet("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", fetch_live=True))
        assert any(f["severity"] == "critical" and f["collector"] == "abusech_threatfox" for f in res["findings"])
        assert any(f["severity"] == "critical" and f["collector"] == "tronscan_public" for f in res["findings"])


def test_ecosystem_and_report_api_endpoints(monkeypatch):
    monkeypatch.setitem(config.config["platform"], "serverless", True)
    monkeypatch.setitem(config.config["turnstile"], "secret", "")
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        cfg = client.get("/api/v1/config/public").json()["data"]
        assert cfg["koboguard_url"].startswith("https://")

        inst = client.get("/api/v1/ecosystem/ng-institutions")
        assert inst.status_code == 200
        assert inst.json()["data"]["count"] >= 30

        rep = client.get("/api/v1/reports/ng-email-posture?live_dns=false")
        assert rep.status_code == 200
        assert rep.json()["data"]["institution_count"] >= 20

        page = client.get("/reports/ng-email-security")
        assert page.status_code == 200
        assert "Nigerian Banks &amp; Fintechs Email-Security Report" in page.text

        # Crypto wallet scan (offline fetch_live=False) scores 0/100 clear
        r_crypto = client.post(
            "/api/v1/scans",
            json={
                "scan_type": "crypto_wallet",
                "target": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
                "options": {"fetch_live": False},
            },
        )
        assert r_crypto.status_code == 202
        c_data = r_crypto.json()["data"]
        assert c_data["job"]["status"] == "completed"
        assert c_data["job"]["risk_score"] == 0

        # Upload APK to /api/v1/tools/file-metadata
        apk_bytes = _make_test_apk(["com.fake.bank", "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.RECEIVE_SMS"])
        r_apk = client.post(
            "/api/v1/tools/file-metadata",
            files={"file": ("Bank_Promo.apk", apk_bytes, "application/vnd.android.package-archive")},
        )
        assert r_apk.status_code == 200
        assert any(f["severity"] == "critical" and f["category"] == "apk_malware" for f in r_apk.json()["data"]["findings"])


def test_hudson_rock_free_cybercrime_tools_suite(monkeypatch):
    from oranfe.modules.threat_feeds import ThreatFeedsEngine

    assert ThreatFeedsEngine.normalize_apk_identifier("https://play.google.com/store/apps/details?id=com.whatsapp&hl=en") == "com.whatsapp"
    assert ThreatFeedsEngine.normalize_apk_identifier("com.opay.wallet") == "com.opay.wallet"
    with pytest.raises(ValueError):
        ThreatFeedsEngine.normalize_apk_identifier("not an apk")

    engine = ThreatFeedsEngine()
    with (
        patch.object(
            engine,
            "query_hudson_rock",
            new=AsyncMock(
                return_value={
                    "provider": "hudson_rock",
                    "status": "compromised",
                    "compromised": True,
                    "employees_compromised": 12,
                    "users_compromised": 340,
                    "third_party_employees": 4,
                    "stealer_families": {"RedLine": 9, "Lumma": 3},
                    "stealer_records": 12,
                }
            ),
        ),
        patch.object(
            engine,
            "query_hudson_rock_urls",
            new=AsyncMock(
                return_value={
                    "provider": "hudson_rock_urls",
                    "status": "exposed",
                    "employees_urls": ["https://vpn.acme.com/login"],
                    "clients_urls": ["https://portal.acme.com/auth"],
                    "total_urls": 2,
                }
            ),
        ),
        patch.object(
            engine,
            "query_hudson_rock_apk",
            new=AsyncMock(
                return_value={
                    "provider": "hudson_rock_apk",
                    "status": "compromised",
                    "apk": "com.acme.wallet",
                    "compromised": True,
                    "users_compromised": 48,
                    "employees_compromised": 2,
                    "stealer_families": {"Lumma": 48},
                }
            ),
        ),
        patch.object(
            engine,
            "query_hudson_rock_technology",
            new=AsyncMock(
                return_value={
                    "provider": "hudson_rock_tech",
                    "status": "matched",
                    "technology": "citrix",
                    "matches_count": 2,
                    "companies": ["citrix.acme.com", "vpn.example.org"],
                }
            ),
        ),
    ):
        dom = asyncio.run(engine.run_hudson_rock_suite("acme.com", mode="domain"))
        assert len(dom["findings"]) == 2
        assert dom["findings"][0]["severity"] == "critical"

        apk = asyncio.run(engine.run_hudson_rock_suite("https://play.google.com/store/apps/details?id=com.acme.wallet", mode="apk"))
        assert apk["query"] == "com.acme.wallet"
        assert apk["findings"][0]["severity"] == "critical"

        tech = asyncio.run(engine.run_hudson_rock_suite("citrix", mode="technology"))
        assert tech["findings"][0]["evidence"]["companies"] == ["citrix.acme.com", "vpn.example.org"]

    monkeypatch.setitem(config.config["platform"], "serverless", True)
    monkeypatch.setitem(config.config["turnstile"], "secret", "")
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        with patch.object(
            app.state.runtime.orchestrator.threat_feeds,
            "run_hudson_rock_suite",
            new=AsyncMock(
                return_value={
                    "mode": "apk",
                    "query": "com.acme.wallet",
                    "result": {"compromised": True, "users_compromised": 15},
                    "findings": [
                        {
                            "collector": "hudson_rock_apk",
                            "category": "infostealer",
                            "severity": "critical",
                            "title": "Compromised Android App Users Detected for 'com.acme.wallet' (users=15)",
                            "entity_type": "apk",
                            "normalized_value": "com.acme.wallet",
                            "confidence": "verified",
                            "evidence": {"users_compromised": 15},
                        }
                    ],
                }
            ),
        ):
            r1 = client.post("/api/v1/tools/hudson-rock", json={"query": "com.acme.wallet", "mode": "apk"})
            assert r1.status_code == 200
            assert r1.json()["data"]["query"] == "com.acme.wallet"

            r2 = client.post("/api/v1/scans", json={"scan_type": "infostealer", "target": "com.acme.wallet", "options": {"mode": "apk"}})
            assert r2.status_code == 202
            assert r2.json()["data"]["job"]["status"] == "completed"
            assert r2.json()["data"]["job"]["risk_score"] >= 30


def test_domain_search_includes_staff_email_and_password_exposure_redacted():
    storage = Storage(db_path=":memory:")
    storage.index_crawled_leak(
        org_id="org_public",
        url="http://darkpaste123.onion/acme-staff",
        content_sha256="abc999",
        indicator_type="credential_combo",
        indicator_value="finance@acme.com:SuperSecretPass99!",
        domain_hint="acme.com",
        snippet="finance@acme.com combo leak",
    )
    engine = LeakIntelligenceEngine(storage=storage)
    with (
        patch.object(
            engine,
            "_query_xposedornot_domain",
            new=AsyncMock(
                return_value={
                    "provider": "xposedornot_domain",
                    "status": "exposed",
                    "breaches": [
                        {
                            "breach_name": "AcmePortal2024",
                            "domain": "acme.com",
                            "breach_date": "2024",
                            "exposed_records": 4200,
                            "exposed_data": ["Email addresses", "Passwords"],
                            "password_risk": "easytocrack",
                            "details": "Exposed staff emails and password hashes.",
                        }
                    ],
                }
            ),
        ),
        patch.object(
            engine,
            "_query_intelx",
            new=AsyncMock(return_value={"provider": "intelx", "status": "not_configured", "records": []}),
        ),
        patch.object(
            engine,
            "_query_proxynova_comb",
            new=AsyncMock(return_value={"provider": "proxynova_comb", "status": "clean", "total_records": 0, "emails": [], "password_records_count": 0}),
        ),
        patch.object(
            engine.people_osint,
            "discover_staff",
            new=AsyncMock(
                return_value={
                    "domain": "acme.com",
                    "people": [],
                    "emails": [],
                    "candidate_email_map": {},
                    "email_pattern": "",
                    "sources_queried": [],
                    "configured_people_apis": [],
                }
            ),
        ),
    ):
        res = asyncio.run(engine.check_domain_staff_exposure("acme.com", redact=True))
        assert res["exposed"] is True
        assert res["domain_breach_count"] == 1
        assert res["local_staff_leak_hits"] == 1
        # Must expose masked staff email & password-risk counts while NEVER leaking raw plaintext password
        blob = str(res)
        assert "SuperSecretPass99!" not in blob
        assert "fi***@acme.com" in blob
        assert any(f["collector"] == "xposedornot_domain" and f["severity"] == "critical" for f in res["findings"])
        assert any(f["collector"] == "crawled_leak_index" and f["evidence"]["password_records_count"] == 1 for f in res["findings"])


def test_hudson_rock_normalizes_stealer_families_urls_and_third_party_staff():
    import subprocess
    from pathlib import Path
    from unittest.mock import MagicMock
    from oranfe.modules.threat_feeds import ThreatFeedsEngine

    raw_payload = {
        "employees": 0,
        "users": 3,
        "third_parties": 2,
        "stealers": [],
        "last_employee_compromised": "1970-01-01T00:00:00.000Z",
        "last_user_compromised": "2025-06-04T13:38:10.000Z",
        "employeePasswords": {
            "totalPass": 0,
            "too_weak": {"qty": 0, "perc": 0},
            "weak": {"qty": 0, "perc": 0},
            "medium": {"qty": 0, "perc": 0},
            "strong": {"qty": 0, "perc": 0},
        },
        "userPasswords": {
            "totalPass": 3,
            "too_weak": {"qty": 0, "perc": 0},
            "weak": {"qty": 0, "perc": 0},
            "medium": {"qty": 0, "perc": 0},
            "strong": {"qty": 3, "perc": 100},
        },
        "stealerFamilies": {"RedLine": 1, "Lumma": 1, "total": 2},
        "thirdPartyDomains": [{"domain": "vendor-portal.ng", "occurrence": 2}],
        "data": {
            "employees_urls": [{"url": "https://sso.acme.ng/login", "occurrence": 3}],
            "clients_urls": [{"url": "https://app.acme.ng", "occurrence": 1}],
        },
    }
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = raw_payload

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.get.return_value = mock_resp

    engine = ThreatFeedsEngine()
    with patch("oranfe.modules.threat_feeds.httpx.AsyncClient", return_value=mock_client):
        res = asyncio.run(engine.query_hudson_rock("acme.ng", "domain"))

    assert res["compromised"] is True
    assert res["third_party_employees"] == 2
    assert res["stealer_families"] == ["RedLine (1)", "Lumma (1)"]
    assert res["third_party_domains"] == ["vendor-portal.ng (2)"]
    assert res["last_employee_compromised"] == ""
    assert res["last_user_compromised"] == "2025-06-04"
    assert res["employee_password_strength"] == ""
    assert res["user_password_strength"] == "3 total · strong: 3 (100%)"
    assert "https://sso.acme.ng/login (3 hit(s))" in res["urls"]
    assert "Third-party staff (2)" in res["attribution_note"]

    # Enriching a domain with only third-party staff must show third_party_staff=2, not (stealers=0, employees=0, users=0)
    with (
        patch.object(engine, "query_hudson_rock", new=AsyncMock(return_value=res)),
        patch.object(engine, "query_hudson_rock_urls", new=AsyncMock(return_value={"status": "clean", "employees_urls": [], "clients_urls": []})),
        patch.object(engine, "query_ransomware_live", new=AsyncMock(return_value={"status": "clean", "victims": []})),
        patch.object(engine, "query_alienvault_otx", new=AsyncMock(return_value={"status": "clean", "pulse_count": 0})),
        patch.object(engine, "query_abusech_urlhaus", new=AsyncMock(return_value={"status": "not_configured", "matches": 0})),
        patch.object(engine, "query_abusech_threatfox", new=AsyncMock(return_value={"status": "not_configured", "iocs": []})),
        patch.object(engine, "query_virustotal", new=AsyncMock(return_value={"status": "not_configured"})),
        patch.object(engine, "query_securitytrails", new=AsyncMock(return_value={"status": "not_configured"})),
        patch.object(engine, "query_leakcheck", new=AsyncMock(return_value={"status": "not_configured"})),
        patch.object(engine, "query_dehashed", new=AsyncMock(return_value={"status": "not_configured"})),
    ):
        enriched = asyncio.run(engine.enrich_indicator("acme.ng", kind="domain"))
    hr_findings = [f for f in enriched["findings"] if f["collector"] == "hudson_rock"]
    assert len(hr_findings) == 1
    assert "third_party_staff=2" in hr_findings[0]["title"]
    assert "stealers=0, employees=0, users=0" not in hr_findings[0]["title"]

    # Verify frontend formatEvidenceValue never renders "[object Object]"
    app_js = (Path(__file__).resolve().parents[1] / "src/oranfe/web/static/app.js").read_text(encoding="utf-8")
    start = app_js.index("function formatEvidenceValue(val)")
    end = app_js.index("function renderEvidenceRows(ev)")
    fn_src = app_js[start:end]
    node_script = (
        fn_src
        + "\nconst cases = ["
        + "formatEvidenceValue({RedLine: 2, Lumma: 1, total: 3}),"
        + "formatEvidenceValue([{url: 'https://sso.acme.ng', occurrence: 3}, {domain: 'partner.ng', count: 1}]),"
        + "formatEvidenceValue({nested: {a: 1}})"
        + "];\n"
        + "if (cases.some((c) => c.includes('[object Object]'))) process.exit(1);\n"
        + "console.log(JSON.stringify(cases));\n"
    )
    proc = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    assert "RedLine (2), Lumma (1)" in proc.stdout
    assert "https://sso.acme.ng (3), partner.ng (1)" in proc.stdout
    assert "[object Object]" not in proc.stdout


def test_proxynova_comb_and_passive_public_email_discovery_list_emails_without_passwords():
    from unittest.mock import MagicMock

    storage = Storage(db_path=":memory:")
    engine = LeakIntelligenceEngine(storage=storage)

    comb_resp = MagicMock()
    comb_resp.status_code = 200
    comb_resp.json.return_value = {
        "count": 2,
        "lines": [
            "ops@cybercorp.ng:DoNotEverLeakThisPass!",
            "cto@cybercorp.ng:AnotherSecret999",
            "stray@otherdomain.com:IgnoreMe123",
        ],
    }
    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.get.return_value = comb_resp

    async def _fake_hr_email(addr: str, kind: str = "email"):
        if addr == "ada.lovelace@cybercorp.ng":
            return {
                "compromised": True,
                "stealer_records": 1,
                "affected_machines": ["LAPTOP-SEC · Windows 11 · 2025-05-01"],
                "urls": ["https://sso.cybercorp.ng/login"],
            }
        return {"compromised": False, "stealer_records": 0}

    with (
        patch("oranfe.modules.leak_intelligence.httpx.AsyncClient", return_value=mock_client),
        patch.object(engine, "_query_xposedornot_domain", new=AsyncMock(return_value={"status": "clean", "breaches": []})),
        patch.object(engine, "_query_intelx", new=AsyncMock(return_value={"status": "not_configured", "records": []})),
        patch.object(
            engine.people_osint,
            "discover_staff",
            new=AsyncMock(
                return_value={
                    "domain": "cybercorp.ng",
                    "people": [
                        {
                            "name": "Ada Lovelace",
                            "role": "CTO",
                            "email": "",
                            "linkedin": "https://linkedin.com/in/adalovelace",
                            "source": "website_team",
                        }
                    ],
                    "emails": ["info@cybercorp.ng"],
                    "candidate_email_map": {
                        "ada.lovelace@cybercorp.ng": {"name": "Ada Lovelace", "role": "CTO"}
                    },
                    "email_pattern": "{first}.{last}",
                    "sources_queried": ["website", "ubuntu_pgp", "github_people"],
                    "configured_people_apis": [],
                }
            ),
        ),
        patch.object(
            engine,
            "_query_leakcheck_public",
            new=AsyncMock(
                side_effect=lambda addr: (
                    {
                        "provider": "leakcheck_public",
                        "status": "exposed",
                        "found": 1,
                        "sources": ["CorpLeak2025 (2025-01)"],
                        "fields": ["password", "name"],
                    }
                    if addr == "ada.lovelace@cybercorp.ng"
                    else {"provider": "leakcheck_public", "status": "clean", "found": 0, "sources": [], "fields": []}
                )
            ),
        ),
        patch.object(
            engine,
            "_query_xposedornot",
            new=AsyncMock(return_value={"status": "clean", "breaches": []}),
        ),
    ):
        res = asyncio.run(
            engine.check_domain_staff_exposure(
                "cybercorp.ng",
                redact=True,
                hudson_rock_email_fn=_fake_hr_email,
            )
        )

    blob = str(res)
    assert "DoNotEverLeakThisPass!" not in blob
    assert "AnotherSecret999" not in blob
    assert "otherdomain.com" not in blob
    assert res["comb_staff_leak_hits"] == 2
    assert res["public_emails_compromised"] == 1
    comb_finding = next(f for f in res["findings"] if f["collector"] == "proxynova_comb")
    assert comb_finding["evidence"]["sample_staff_emails"] == ["op***@cybercorp.ng", "ct***@cybercorp.ng"]
    assert comb_finding["evidence"]["password_records_count"] == 2
    pub_finding = next(f for f in res["findings"] if f["collector"] == "public_staff_email_audit")
    assert pub_finding["severity"] == "critical"
    assert pub_finding["evidence"]["compromised_names"] == ["Ada Lovelace (CTO)"]
    assert pub_finding["evidence"]["sample_staff_emails"] == ["ad***@cybercorp.ng"]
    assert "CorpLeak2025 (2025-01)" in pub_finding["evidence"]["breaches"]
    assert "https://sso.cybercorp.ng/login" in pub_finding["evidence"]["urls"]
    # Only the compromised person is listed: the rest of the roster is neither shown nor stored.
    for key in ("staff_directory", "public_emails_checked", "email_pattern"):
        assert key not in pub_finding["evidence"]
        assert key not in res
    assert "info@cybercorp.ng" not in blob


def test_people_osint_extracts_names_and_emails_from_html_pgp_hunter_tomba_and_brave():
    from unittest.mock import MagicMock
    from oranfe.modules.people_osint import PeopleAndStaffOSINT, generate_candidate_emails

    html = """
    <html><head>
      <script type="application/ld+json">
        {"@type":"Organization","founder":{"@type":"Person","name":"Adetokunbo Omotosho","jobTitle":"CEO"}}
      </script>
    </head><body>
      <div><h3>Ayomide Daniels</h3><p>Co-Founder &amp; Head of Technology</p></div>
      <input type="email" placeholder="john@cybercorp.ng" />
      <a href="mailto:info@cybercorp.ng">info@cybercorp.ng</a>
    </body></html>
    """
    people, emails = PeopleAndStaffOSINT._extract_people_from_html(html, "cybercorp.ng")
    names = {p["name"] for p in people}
    assert "Adetokunbo Omotosho" in names
    assert "Ayomide Daniels" in names
    assert emails == ["info@cybercorp.ng"]
    assert "john@cybercorp.ng" not in emails

    # Wikipedia & Google News RSS zero-key executive extractors
    wiki_people = PeopleAndStaffOSINT._extract_names_from_wiki_text(
        "| founder = [[Shola Akinlade]], [[Ezra Olubi]]\n",
        "Paystack was founded in 2015 by Shola Akinlade and Ezra Olubi.",
    )
    assert {p["name"] for p in wiki_people} == {"Shola Akinlade", "Ezra Olubi"}
    news_people = PeopleAndStaffOSINT._extract_names_from_news_titles(
        [
            "Tosin Eniolorunda - Co-founder and Group CEO, Moniepoint Group - yespress.io",
            "Moniepoint CEO Tosin Eniolorunda speaks on fintech growth - TechCabal",
        ],
        "Moniepoint",
    )
    assert [p["name"] for p in news_people] == ["Tosin Eniolorunda"]
    assert generate_candidate_emails("Adetokunbo Omotosho", "cybercorp.ng", "{first}.{last}")[0] == "adetokunbo.omotosho@cybercorp.ng"

    # PGP HKP uid name + email extraction
    pgp_resp = MagicMock()
    pgp_resp.status_code = 200
    pgp_resp.text = "info:1:1\nuid:Gbolade%20Awelewa%20<gbolade@cybercorp.ng>:1700000000::\n"
    pgp_client = AsyncMock()
    pgp_client.__aenter__.return_value = pgp_client
    pgp_client.get.return_value = pgp_resp

    collector = PeopleAndStaffOSINT()
    with patch("oranfe.modules.people_osint.httpx.AsyncClient", return_value=pgp_client):
        pgp = asyncio.run(collector.collect_pgp_people("cybercorp.ng"))
    assert pgp["emails"] == ["gbolade@cybercorp.ng"]
    assert pgp["people"][0]["name"] == "Gbolade Awelewa"

    # Hunter.io + Brave Search optional free-tier APIs
    hunter_resp = MagicMock()
    hunter_resp.status_code = 200
    hunter_resp.json.return_value = {
        "data": {
            "pattern": "{first}.{last}",
            "emails": [
                {
                    "value": "chidi.okafor@cybercorp.ng",
                    "first_name": "Chidi",
                    "last_name": "Okafor",
                    "position": "Security Architect",
                    "linkedin": "https://linkedin.com/in/chidiokafor",
                }
            ],
        }
    }
    hunter_client = AsyncMock()
    hunter_client.__aenter__.return_value = hunter_client
    hunter_client.get.return_value = hunter_resp
    collector.hunter_key = "test-hunter-key"
    with patch("oranfe.modules.people_osint.httpx.AsyncClient", return_value=hunter_client):
        h_res = asyncio.run(collector.query_hunter_domain("cybercorp.ng"))
    assert h_res["pattern"] == "{first}.{last}"
    assert h_res["people"][0]["name"] == "Chidi Okafor"
    assert h_res["emails"] == ["chidi.okafor@cybercorp.ng"]

    brave_resp_1 = MagicMock()
    brave_resp_1.status_code = 200
    brave_resp_1.json.return_value = {
        "web": {
            "results": [
                {
                    "title": "Ngozi Eze - Chief Information Security Officer - Cybercorp | LinkedIn",
                    "url": "https://ng.linkedin.com/in/ngozieze",
                }
            ]
        }
    }
    brave_resp_2 = MagicMock()
    brave_resp_2.status_code = 200
    brave_resp_2.json.return_value = {
        "web": {"results": [{"title": "Contact", "description": "Reach press@cybercorp.ng"}]}
    }
    brave_client = AsyncMock()
    brave_client.__aenter__.return_value = brave_client
    brave_client.get.side_effect = [brave_resp_1, brave_resp_2]
    collector.brave_key = "test-brave-key"
    with patch("oranfe.modules.people_osint.httpx.AsyncClient", return_value=brave_client):
        b_res = asyncio.run(collector.query_brave_staff("cybercorp.ng"))
    assert b_res["people"][0]["name"] == "Ngozi Eze"
    assert "Chief Information Security Officer" in b_res["people"][0]["role"]
    assert b_res["emails"] == ["press@cybercorp.ng"]
