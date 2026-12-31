"""
Unified External Threat Intelligence & Additional OSINT Feeds Engine.

Zero-Key Free Feeds (active out of the box):
  1. Hudson Rock Cavalier (Infostealer malware exposure for emails, domains, usernames)
  2. CISA KEV Catalog (actively exploited CVE & ransomware escalation)
  3. Ransomware.live (ransomware extortion / victim leak-site monitoring)
  4. AlienVault OTX (threat pulses, malware families, MITRE ATT&CK tags)
  5. abuse.ch URLhaus & ThreatFox (malware distribution, C2 & botnet IOCs)
  6. GreyNoise Community (RIOT benign scanner vs. opportunistic noise vs. malicious IP)
  7. RIPEstat BGP/ASN + Passive DNSBL Reputation (Spamhaus / SpamCop / Barracuda)

Optional Keyed Enterprise Integrations (auto-activate when key is set in .env):
  8. VirusTotal v3 (IP, domain & SHA-256 multi-engine verdicts)
  9. AbuseIPDB v2 (crowdsourced IP abuse confidence score & Tor exit flag)
 10. Censys Search v2 (independent external host/service/TLS exposure)
 11. SecurityTrails (passive DNS & comprehensive subdomain inventory)
 12. LeakCheck & DeHashed (extended historical breach & stealer enrichment, redacted)
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, quote, urlparse

import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache, async_retry
from ..core.security import build_dns_resolver, validate_domain, validate_public_ip
from ..utils.logger import setup_logger
from .pii_secret_scanner import mask_sensitive

logger = setup_logger(__name__)

SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}$")

DNSBL_ZONES = (
    ("Spamhaus ZEN", "zen.spamhaus.org"),
    ("SpamCop", "bl.spamcop.net"),
    ("Barracuda", "b.barracudacentral.org"),
)


RESERVED_TEST_DOMAINS = ("example.com", "example.net", "example.org")
RESERVED_TEST_TLDS = ("example", "test", "invalid", "localhost")


def is_reserved_test_domain(domain: str) -> bool:
    """RFC 2606/6761 documentation domains: public feeds mention them constantly, never meaningfully."""
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return False
    if any(d == r or d.endswith("." + r) for r in RESERVED_TEST_DOMAINS):
        return True
    return d.rsplit(".", 1)[-1] in RESERVED_TEST_TLDS


def _victim_host(website: Any) -> str:
    raw = str(website or "").strip().lower()
    raw = re.sub(r"^[a-z]+://", "", raw).split("/")[0].split(":")[0]
    return raw[4:] if raw.startswith("www.") else raw


def classify_ransomware_victims(
    items: List[Dict[str, Any]], domain: str, term: str
) -> List[Dict[str, Any]]:
    """
    Keep only victims that genuinely relate to the queried domain.

    The upstream search is a substring match on the bare label (`example` matches every
    victim containing "example"), so each hit is verified here:
      - match_type "domain": the victim's website is the domain or one of its subdomains
      - match_type "name":   the label appears as a whole word in the victim name
    Everything else is dropped.
    """
    domain = (domain or "").strip().lower().rstrip(".")
    word = re.compile(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])") if term else None
    matched: List[Dict[str, Any]] = []
    for v in items:
        host = _victim_host(v.get("website") or v.get("domain"))
        name = str(v.get("victim") or v.get("post_title") or "").lower()
        if domain and host and (host == domain or host.endswith("." + domain)):
            match_type = "domain"
        elif word is not None and word.search(name):
            match_type = "name"
        else:
            continue
        matched.append(
            {
                "victim": v.get("victim") or v.get("post_title"),
                "group": v.get("group") or v.get("group_name"),
                "discovered": v.get("discovered") or v.get("attackdate"),
                "website": v.get("website"),
                "country": v.get("country"),
                "match_type": match_type,
            }
        )
    return matched


def ransomware_finding_attrs(victims: List[Dict[str, Any]]) -> Dict[str, str]:
    """Severity/confidence/title qualifier for a ransomware.live result, based on match quality."""
    types = {v.get("match_type") for v in victims}
    if "domain" in types or types == {None}:
        # Domain-verified (or legacy results without match info): keep the original treatment.
        return {
            "severity": "critical",
            "confidence": "possible" if types == {None} else "probable",
            "qualifier": "Potential Ransomware Extortion Leak-Site Mention",
        }
    return {
        "severity": "medium",
        "confidence": "possible",
        "qualifier": "Possible Name Match on Ransomware Leak Site (verify manually)",
    }


def otx_severity(pulse_count: int, reputation: Any = 0) -> str:
    """Pulse volume alone is weak evidence (popular domains appear in hundreds); reputation is the real signal."""
    try:
        if float(reputation or 0) < 0:
            return "high"
    except (TypeError, ValueError):
        pass
    return "medium" if pulse_count >= 10 else "low"


def detect_indicator_type(indicator: str) -> str:
    """Auto-classify an OSINT indicator as ip, email, sha256, domain, or username."""
    raw = (indicator or "").strip()
    if not raw:
        raise ValueError("Indicator is required.")
    if SHA256_RE.match(raw):
        return "sha256"
    if EMAIL_RE.match(raw):
        return "email"
    try:
        ipaddress.ip_address(raw)
        return "ip"
    except ValueError:
        pass
    if "." in raw and " " not in raw:
        return "domain"
    return "username"


def _query_dnsbl_sync(ip: str, timeout: float = 2.5) -> Dict[str, Any]:
    """Check whether a public IPv4 address appears on major passive DNSBL reputation zones."""
    ip_obj = ipaddress.ip_address(ip)
    if ip_obj.version != 4:
        return {"status": "skipped_ipv6", "listed_zones": []}
    reversed_octets = ".".join(reversed(ip.split(".")))
    resolver = build_dns_resolver(timeout=timeout)
    listed: List[Dict[str, str]] = []
    for label, zone in DNSBL_ZONES:
        try:
            ans = resolver.resolve(f"{reversed_octets}.{zone}", "A")
            codes = [str(r) for r in ans]
            # Ignore Spamhaus public-resolver policy error codes (127.255.255.x)
            real_codes = [c for c in codes if not c.startswith("127.255.255.")]
            if real_codes:
                listed.append({"zone": label, "fqdn": zone, "codes": ", ".join(real_codes)})
        except Exception:
            continue
    return {
        "status": "listed" if listed else "clean",
        "zones_checked": len(DNSBL_ZONES),
        "listed_zones": listed,
    }


class ThreatFeedsEngine:
    """Resilient, single-flight-cached multi-feed OSINT & Threat Intelligence engine."""

    def __init__(
        self,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
    ):
        self.cache = cache or SingleFlightCache(default_ttl=900)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.timeout = float(config.get("resilience.http_timeout_seconds", 12))

        # Google Threat Intelligence uses the same v3 API; a GTI key can be supplied via GTI_API_KEY.
        self.vt_key = config.get("feeds.virustotal_api_key", "") or config.get("feeds.gti_api_key", "")
        self.abuseipdb_key = config.get("feeds.abuseipdb_api_key", "")
        self.otx_key = config.get("feeds.otx_api_key", "")
        self.greynoise_key = config.get("feeds.greynoise_api_key", "")
        self.censys_id = config.get("feeds.censys_api_id", "")
        self.censys_secret = config.get("feeds.censys_api_secret", "")
        self.securitytrails_key = config.get("feeds.securitytrails_api_key", "")
        self.leakcheck_key = config.get("feeds.leakcheck_api_key", "")
        self.dehashed_email = config.get("feeds.dehashed_email", "")
        self.dehashed_key = config.get("feeds.dehashed_api_key", "")
        self.abusech_key = config.get("feeds.abusech_auth_key", "")
        self.kev_url = (
            config.get("feeds.cisa_kev_url")
            or "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        )
        self.hudsonrock_base = (
            config.get("feeds.hudsonrock_base_url")
            or "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
        ).rstrip("/")
        self.ransomware_base = (
            config.get("feeds.ransomware_live_url") or "https://api.ransomware.live/v2"
        ).rstrip("/")

    # --- 1. Hudson Rock Cavalier (FREE Infostealer Malware Intelligence Suite) ---

    @staticmethod
    def _format_stealer_families(raw_sf: Any) -> List[str]:
        """Normalize Hudson Rock stealerFamilies (dict or list) into clean readable strings."""
        out: List[str] = []
        if isinstance(raw_sf, dict):
            for k, v in raw_sf.items():
                name = str(k or "").strip()
                if not name or name.lower() == "total":
                    continue
                if isinstance(v, (int, float)) and v > 0:
                    out.append(f"{name} ({int(v)})")
                elif isinstance(v, dict):
                    cnt = v.get("count") or v.get("occurrence") or v.get("total")
                    out.append(f"{name} ({cnt})" if cnt else name)
                elif isinstance(v, str) and v.strip():
                    out.append(f"{name} ({v.strip()})")
        elif isinstance(raw_sf, list):
            for item in raw_sf:
                if isinstance(item, dict):
                    name = str(item.get("name") or item.get("family") or item.get("stealer") or "").strip()
                    cnt = item.get("count") or item.get("occurrence")
                    if name:
                        out.append(f"{name} ({cnt})" if cnt else name)
                elif item:
                    out.append(str(item).strip())
        return out[:15]

    @staticmethod
    def _extract_hr_urls(raw_items: Any, limit: int = 25) -> List[str]:
        """Normalize Hudson Rock URL entries (strings or {url, occurrence} dicts) into clean strings."""
        out: List[str] = []
        seen = set()
        if not isinstance(raw_items, list):
            return out
        for item in raw_items:
            if isinstance(item, dict):
                url_val = str(item.get("url") or item.get("domain") or item.get("hostname") or "").strip()
                occ = item.get("occurrence") or item.get("count")
                if not url_val or url_val in seen:
                    continue
                seen.add(url_val)
                out.append(f"{url_val} ({occ} hit(s))" if occ else url_val)
            elif isinstance(item, str) and item.strip():
                u = item.strip()
                if u not in seen:
                    seen.add(u)
                    out.append(u)
            if len(out) >= limit:
                break
        return out

    @staticmethod
    def _extract_hr_third_party_domains(raw: Dict[str, Any]) -> List[str]:
        """Extract affected third-party / vendor domains from Hudson Rock search-by-domain payloads."""
        raw_tp = raw.get("thirdPartyDomains") or raw.get("third_party_domains") or []
        out: List[str] = []
        if isinstance(raw_tp, list):
            for item in raw_tp[:20]:
                if isinstance(item, dict):
                    dom = str(item.get("domain") or item.get("url") or item.get("name") or "").strip()
                    occ = item.get("occurrence") or item.get("count")
                    if dom:
                        out.append(f"{dom} ({occ})" if occ else dom)
                elif isinstance(item, str) and item.strip():
                    out.append(item.strip())
        elif isinstance(raw_tp, dict):
            for k, v in list(raw_tp.items())[:20]:
                if k:
                    out.append(f"{k} ({v})" if v else str(k))
        return out

    @staticmethod
    def _format_hr_password_stats(raw_pw: Any) -> str:
        """Format Hudson Rock employeePasswords/userPasswords into a concise readable summary."""
        if not isinstance(raw_pw, dict) or not raw_pw:
            return ""
        total = raw_pw.get("totalPass") or raw_pw.get("total") or 0
        try:
            total_int = int(total or 0)
        except (TypeError, ValueError):
            total_int = 0
        parts: List[str] = []
        if total_int > 0:
            parts.append(f"{total_int} total")
        for key, label in (
            ("too_weak", "too weak"),
            ("weak", "weak"),
            ("medium", "medium"),
            ("strong", "strong"),
        ):
            bucket = raw_pw.get(key)
            if isinstance(bucket, dict):
                qty = int(bucket.get("qty") or bucket.get("count") or 0)
                perc = bucket.get("perc")
                if qty > 0:
                    parts.append(f"{label}: {qty} ({perc}%)" if perc is not None else f"{label}: {qty}")
            elif isinstance(bucket, (int, float)) and bucket > 0:
                parts.append(f"{label}: {int(bucket)}")
        return " · ".join(parts)

    @staticmethod
    def _clean_hr_date(val: Any) -> str:
        """Normalize ISO date strings and drop Unix-epoch zero placeholders (1970-01-01)."""
        text = str(val or "").strip()
        if not text or text.startswith("1970-01-01"):
            return ""
        return text[:10] if len(text) >= 10 and text[4] == "-" and text[7] == "-" else text

    @staticmethod
    def normalize_apk_identifier(raw_input: str) -> str:
        """Extract Android APK package ID from either a Google Play URL or bare package name."""
        text = (raw_input or "").strip()
        if not text:
            raise ValueError("APK package name or Google Play URL is required.")
        if text.lower().startswith(("http://", "https://")):
            parsed = urlparse(text)
            pkg = (parse_qs(parsed.query).get("id") or [""])[0].strip()
            if not pkg:
                raise ValueError("Could not extract '?id=<package>' from Google Play URL.")
            text = pkg
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+$", text):
            raise ValueError(f"Invalid Android APK package name: {raw_input!r} (expected e.g. 'com.whatsapp').")
        return text.lower()

    async def query_hudson_rock(self, indicator: str, kind: str = "email") -> Dict[str, Any]:
        """Query Hudson Rock Cavalier free OSINT API for infostealer compromises (email/domain/username/ip)."""
        clean = (indicator or "").strip().lower()
        endpoint_map = {
            "email": ("search-by-email", "email"),
            "domain": ("search-by-domain", "domain"),
            "username": ("search-by-username", "username"),
            "ip": ("search-by-ip", "ip"),
        }
        if kind not in endpoint_map:
            return {"provider": "hudson_rock", "status": "unsupported"}

        ep, param = endpoint_map[kind]
        cache_key = f"hudsonrock:{kind}:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("hudson_rock")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"{self.hudsonrock_base}/{ep}",
                        params={param: clean},
                        headers={"User-Agent": "Oranfe/1.2"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "hudson_rock", "status": "degraded", "http_status": resp.status_code}
                    raw = resp.json() or {}
                    stealers = raw.get("stealers") or []
                    employees = int(raw.get("employees", 0) or 0)
                    users = int(raw.get("users", 0) or 0)
                    third_parties = int(raw.get("third_parties", 0) or 0)
                    total_corp_svcs = int(raw.get("totalCorporateServices", 0) or 0)
                    total_user_svcs = int(raw.get("totalUserServices", 0) or 0)
                    stealer_families = self._format_stealer_families(raw.get("stealerFamilies"))
                    third_party_domains = self._extract_hr_third_party_domains(raw)
                    data_block = raw.get("data") if isinstance(raw.get("data"), dict) else {}
                    stats = raw.get("stats") if isinstance(raw.get("stats"), dict) else {}
                    emp_urls = self._extract_hr_urls(
                        data_block.get("employees_urls")
                        or stats.get("employees_urls")
                        or raw.get("employees_urls")
                        or []
                    )
                    cli_urls = self._extract_hr_urls(
                        data_block.get("clients_urls")
                        or stats.get("clients_urls")
                        or raw.get("clients_urls")
                        or []
                    )
                    extra_urls = self._extract_hr_urls(
                        data_block.get("all_urls")
                        or data_block.get("third_party_urls")
                        or raw.get("third_party_urls")
                        or []
                    )
                    applications = self._extract_hr_urls(raw.get("applications") or [], limit=15)
                    emp_pw_raw = (
                        raw.get("employeePasswords")
                        or raw.get("employee_passwords")
                        or stats.get("employees_passwords")
                        or {}
                    )
                    user_pw_raw = (
                        raw.get("userPasswords")
                        or raw.get("user_passwords")
                        or stats.get("users_passwords")
                        or {}
                    )
                    emp_pw_summary = self._format_hr_password_stats(emp_pw_raw)
                    user_pw_summary = self._format_hr_password_stats(user_pw_raw)
                    last_emp = self._clean_hr_date(raw.get("last_employee_compromised"))
                    last_usr = self._clean_hr_date(raw.get("last_user_compromised"))
                    compromised = bool(stealers or employees > 0 or users > 0 or third_parties > 0)
                    safe_stealers = []
                    affected_machines: List[str] = []
                    for s in stealers[:10]:
                        if not isinstance(s, dict):
                            continue
                        top_logins = self._extract_hr_urls(s.get("top_logins") or [], limit=8)
                        entry = {
                            "date_compromised": s.get("date_compromised"),
                            "malware_path": str(s.get("malware_path", ""))[:120],
                            "operating_system": s.get("operating_system"),
                            "computer_name": s.get("computer_name"),
                            "antiviruses": [str(a) for a in (s.get("antiviruses") or [])[:5] if a],
                            "top_logins": top_logins,
                        }
                        safe_stealers.append(entry)
                        if not stealer_families and s.get("stealer_family"):
                            sf_name = str(s.get("stealer_family")).strip()
                            if sf_name and sf_name not in stealer_families:
                                stealer_families.append(sf_name)
                        parts = [
                            p
                            for p in (
                                str(s.get("computer_name") or "").strip(),
                                str(s.get("operating_system") or "").strip(),
                                str(s.get("date_compromised") or "").strip(),
                            )
                            if p
                        ]
                        if parts:
                            affected_machines.append(" · ".join(parts))

                    all_urls: List[str] = []
                    for u in emp_urls[:8] + cli_urls[:8] + extra_urls[:8]:
                        if u not in all_urls:
                            all_urls.append(u)
                    all_urls = all_urls[:12]
                    if not all_urls and safe_stealers:
                        all_urls = [u for st in safe_stealers for u in st.get("top_logins", [])][:10]

                    attribution_note = ""
                    if compromised and not safe_stealers and kind == "domain":
                        tp_prefix = (
                            f"Third-party staff ({third_parties}) = employees of external vendors/partners "
                            f"whose infected machines had saved logins for '{clean}'. "
                            if third_parties > 0
                            else ""
                        )
                        attribution_note = (
                            f"{tp_prefix}Hudson Rock's free domain API only returns aggregate counts, stealer "
                            "families, compromised portals, and third-party websites — individual victim email "
                            "addresses are withheld on the free tier. Oranfe also runs ProxyNova COMB and passive "
                            "public email checks below. To name the compromised people, configure HIBP_API_KEY "
                            "(domain verified in HIBP), DEHASHED_API_KEY or LEAKCHECK_API_KEY; names and emails "
                            "show in full once the domain is verified with a DNS TXT record (Tool 03)."
                        )

                    return {
                        "provider": "hudson_rock",
                        "status": "compromised" if compromised else "clean",
                        "compromised": compromised,
                        "stealer_records": len(safe_stealers),
                        "employees_compromised": employees,
                        "users_compromised": users,
                        "third_party_employees": third_parties,
                        "third_party_domains": third_party_domains,
                        "total_corporate_services": total_corp_svcs,
                        "total_user_services": total_user_svcs,
                        "stealer_families": stealer_families,
                        "employee_password_strength": emp_pw_summary,
                        "user_password_strength": user_pw_summary,
                        "applications": applications,
                        "urls": all_urls,
                        "employees_urls": emp_urls,
                        "clients_urls": cli_urls,
                        "affected_machines": affected_machines,
                        "attribution_note": attribution_note,
                        "last_employee_compromised": last_emp,
                        "last_user_compromised": last_usr,
                        "stealers": safe_stealers,
                        "message": raw.get("message", ""),
                        "source_url": "https://www.hudsonrock.com/cavaliergpt",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=1200)
            out = dict(data)
            out["cache_hit"] = hit
            return out
        except Exception as exc:
            logger.warning(f"Hudson Rock lookup degraded: {exc}")
            return {"provider": "hudson_rock", "status": "unavailable", "compromised": False, "error": str(exc)}

    async def query_hudson_rock_urls(self, domain: str) -> Dict[str, Any]:
        """Query Hudson Rock `urls-by-domain` for Shadow IT & compromised corporate/user URLs."""
        clean = validate_domain(domain)
        cache_key = f"hudsonrock:urls:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("hudson_rock")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"{self.hudsonrock_base}/urls-by-domain",
                        params={"domain": clean},
                        headers={"User-Agent": "Oranfe/1.2"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "hudson_rock_urls", "status": "degraded", "employees_urls": [], "clients_urls": []}
                    raw = resp.json() or {}
                    data = raw.get("data") if isinstance(raw.get("data"), dict) else raw
                    emp_urls = self._extract_hr_urls(data.get("employees_urls") or [])
                    cli_urls = self._extract_hr_urls(data.get("clients_urls") or [])
                    return {
                        "provider": "hudson_rock_urls",
                        "status": "exposed" if (emp_urls or cli_urls) else "clean",
                        "employees_urls": emp_urls,
                        "clients_urls": cli_urls,
                        "total_urls": len(emp_urls) + len(cli_urls),
                        "source_url": "https://www.hudsonrock.com/cavaliergpt",
                    }

            return await cb.call(_req)

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=1200)
            out = dict(data)
            out["cache_hit"] = hit
            return out
        except Exception as exc:
            logger.warning(f"Hudson Rock URLs lookup degraded: {exc}")
            return {"provider": "hudson_rock_urls", "status": "unavailable", "employees_urls": [], "clients_urls": []}

    async def query_hudson_rock_technology(self, technology: str) -> Dict[str, Any]:
        """Query Hudson Rock Technology Profiler for exposed companies using a technology (webmail, citrix, adfs, sso)."""
        clean = re.sub(r"[^a-zA-Z0-9._-]", "", (technology or "").strip().lower())
        if len(clean) < 2:
            raise ValueError("Technology keyword must be at least 2 characters (e.g., webmail, citrix, adfs, sso).")
        cache_key = f"hudsonrock:tech:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("hudson_rock")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    # Try Hudson Rock public keyword/technology endpoints in order
                    endpoints = [
                        (f"{self.hudsonrock_base}/search-by-keyword", {"keyword": clean}),
                        ("https://cavalier.hudsonrock.com/api/json/v2/preview/search-by-keyword", {"keyword": clean}),
                    ]
                    raw: Dict[str, Any] = {}
                    ok = False
                    for url, params in endpoints:
                        try:
                            resp = await client.get(url, params=params, headers={"User-Agent": "Oranfe/1.2"})
                            if resp.status_code == 200:
                                raw = resp.json() or {}
                                ok = True
                                break
                        except Exception:
                            continue
                    if not ok:
                        return {
                            "provider": "hudson_rock_tech",
                            "status": "pivot_only",
                            "technology": clean,
                            "companies": [],
                            "matches_count": 0,
                            "source_url": "https://www.hudsonrock.com/free-tools",
                        }
                    items = raw.get("data") or raw.get("results") or raw.get("domains") or raw.get("companies") or []
                    companies: List[str] = []
                    if isinstance(items, list):
                        for item in items[:30]:
                            if isinstance(item, dict):
                                val = item.get("domain") or item.get("url") or item.get("company") or item.get("name")
                                if val:
                                    companies.append(str(val))
                            elif item:
                                companies.append(str(item))
                    total = int(raw.get("total", len(companies)) or len(companies))
                    return {
                        "provider": "hudson_rock_tech",
                        "status": "matched" if (companies or total > 0) else "clean",
                        "technology": clean,
                        "matches_count": total,
                        "companies": companies[:25],
                        "source_url": "https://www.hudsonrock.com/free-tools",
                    }

            return await cb.call(_req)

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=1200)
            out = dict(data)
            out["cache_hit"] = hit
            return out
        except Exception as exc:
            logger.warning(f"Hudson Rock technology profiler degraded: {exc}")
            return {"provider": "hudson_rock_tech", "status": "unavailable", "technology": clean, "companies": [], "matches_count": 0}

    async def query_hudson_rock_apk(self, apk_or_play_url: str) -> Dict[str, Any]:
        """Query Hudson Rock for compromised Android app users by APK package name or Google Play Store URL."""
        pkg = self.normalize_apk_identifier(apk_or_play_url)
        cache_key = f"hudsonrock:apk:{pkg}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("hudson_rock")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    # Try dedicated APK/app endpoint first, falling back to search-by-domain (reverse-domain APK index)
                    endpoints = [
                        (f"{self.hudsonrock_base}/search-by-app", {"app": pkg}),
                        (f"{self.hudsonrock_base}/search-by-domain", {"domain": pkg}),
                    ]
                    raw: Dict[str, Any] = {}
                    ok = False
                    for url, params in endpoints:
                        try:
                            resp = await client.get(url, params=params, headers={"User-Agent": "Oranfe/1.2"})
                            if resp.status_code == 200:
                                raw = resp.json() or {}
                                ok = True
                                if raw.get("users") or raw.get("employees") or raw.get("stealers"):
                                    break
                        except Exception:
                            continue
                    if not ok:
                        return {
                            "provider": "hudson_rock_apk",
                            "status": "unavailable",
                            "apk": pkg,
                            "compromised": False,
                            "users_compromised": 0,
                            "employees_compromised": 0,
                            "source_url": "https://www.hudsonrock.com/free-tools",
                        }
                    users = int(raw.get("users", 0) or 0)
                    employees = int(raw.get("employees", 0) or 0)
                    third_parties = int(raw.get("third_parties", 0) or 0)
                    stealers = raw.get("stealers") or []
                    compromised = bool(users > 0 or employees > 0 or third_parties > 0 or stealers)
                    return {
                        "provider": "hudson_rock_apk",
                        "status": "compromised" if compromised else "clean",
                        "apk": pkg,
                        "compromised": compromised,
                        "users_compromised": users,
                        "employees_compromised": employees,
                        "third_party_employees": third_parties,
                        "stealer_records": len(stealers),
                        "stealer_families": self._format_stealer_families(raw.get("stealerFamilies")),
                        "last_user_compromised": raw.get("last_user_compromised") or "",
                        "message": raw.get("message", ""),
                        "play_store_url": f"https://play.google.com/store/apps/details?id={quote(pkg)}",
                        "source_url": "https://www.hudsonrock.com/cavaliergpt",
                    }

            return await cb.call(_req)

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=1200)
            out = dict(data)
            out["cache_hit"] = hit
            return out
        except Exception as exc:
            logger.warning(f"Hudson Rock APK lookup degraded: {exc}")
            return {"provider": "hudson_rock_apk", "status": "unavailable", "apk": pkg, "compromised": False, "users_compromised": 0}

    async def run_hudson_rock_suite(
        self, query: str, *, mode: str = "auto", redact: bool = True
    ) -> Dict[str, Any]:
        """Unified entrypoint for all Hudson Rock Cavalier free cybercrime intelligence tools."""
        raw = (query or "").strip()
        if not raw:
            raise ValueError("Query is required.")

        selected = (mode or "auto").strip().lower()
        if selected == "auto":
            if "play.google.com" in raw.lower() or re.match(r"^(?:com|org|net|io|ng|app)\.[a-z0-9_]+\.[a-z0-9_.]+$", raw.lower()):
                selected = "apk"
            elif "@" in raw:
                selected = "email"
            else:
                try:
                    ipaddress.ip_address(raw)
                    selected = "ip"
                except ValueError:
                    selected = "domain" if "." in raw else "username"

        findings: List[Dict[str, Any]] = []
        pivot_links = [
            {"label": "CavalierGPT", "url": "https://www.hudsonrock.com/cavaliergpt"},
            {"label": "Hudson Rock Free Tools", "url": "https://www.hudsonrock.com/free-tools"},
        ]

        if selected == "domain":
            clean = validate_domain(raw)
            dom_res, urls_res = await asyncio.gather(
                self.query_hudson_rock(clean, "domain"),
                self.query_hudson_rock_urls(clean),
            )
            if dom_res.get("compromised"):
                merged_dom_urls: List[str] = list(dom_res.get("urls") or [])
                for u in (urls_res.get("employees_urls") or [])[:8] + (urls_res.get("clients_urls") or [])[:8]:
                    if u not in merged_dom_urls:
                        merged_dom_urls.append(u)
                findings.append(
                    {
                        "collector": "hudson_rock",
                        "category": "infostealer",
                        "severity": "critical" if (dom_res.get("employees_compromised", 0) > 0) else "high",
                        "title": (
                            f"Corporate & Supply-Chain Infostealer Exposure on '{clean}' "
                            f"(employees={dom_res.get('employees_compromised', 0)}, users={dom_res.get('users_compromised', 0)}, "
                            f"third_party_staff={dom_res.get('third_party_employees', 0)})"
                        ),
                        "entity_type": "domain",
                        "normalized_value": clean,
                        "source_url": "https://www.hudsonrock.com/cavaliergpt",
                        "confidence": "verified",
                        "evidence": {
                            "employees_compromised": dom_res.get("employees_compromised", 0),
                            "users_compromised": dom_res.get("users_compromised", 0),
                            "third_party_employees": dom_res.get("third_party_employees", 0),
                            "last_employee_compromised": dom_res.get("last_employee_compromised") or "",
                            "last_user_compromised": dom_res.get("last_user_compromised") or "",
                            "third_party_domains": dom_res.get("third_party_domains") or [],
                            "affected_machines": dom_res.get("affected_machines") or [],
                            "stealer_families": self._format_stealer_families(dom_res.get("stealer_families"))[:8],
                            "employee_password_strength": dom_res.get("employee_password_strength") or "",
                            "user_password_strength": dom_res.get("user_password_strength") or "",
                            "urls": merged_dom_urls[:12],
                            "employees_urls": (urls_res.get("employees_urls") or dom_res.get("employees_urls") or [])[:8],
                            "clients_urls": (urls_res.get("clients_urls") or dom_res.get("clients_urls") or [])[:8],
                            "attribution_note": dom_res.get("attribution_note") or "",
                            "pivot_links": pivot_links,
                        },
                    }
                )
            if urls_res.get("employees_urls") or urls_res.get("clients_urls"):
                all_urls = (urls_res.get("employees_urls") or [])[:10] + (urls_res.get("clients_urls") or [])[:10]
                findings.append(
                    {
                        "collector": "hudson_rock_urls",
                        "category": "attack_surface",
                        "severity": "high" if urls_res.get("employees_urls") else "medium",
                        "title": f"Infostealer Logs Exposed {urls_res.get('total_urls', len(all_urls))} Corporate / Client URL(s) on '{clean}'",
                        "entity_type": "domain",
                        "normalized_value": clean,
                        "source_url": "https://www.hudsonrock.com/free-tools",
                        "confidence": "verified",
                        "evidence": {"urls": all_urls[:12], "pivot_links": pivot_links},
                    }
                )
            if not findings:
                findings.append(
                    {
                        "collector": "hudson_rock",
                        "category": "infostealer",
                        "severity": "info",
                        "title": f"Hudson Rock Domain & Supply-Chain Check Clean for '{clean}'",
                        "entity_type": "domain",
                        "normalized_value": clean,
                        "source_url": "https://www.hudsonrock.com/cavaliergpt",
                        "confidence": "verified",
                        "evidence": {"domain": clean, "pivot_links": pivot_links},
                    }
                )
            return {"mode": selected, "query": clean, "result": dom_res, "urls": urls_res, "findings": findings}

        if selected == "apk":
            apk_res = await self.query_hudson_rock_apk(raw)
            pkg = apk_res.get("apk") or raw
            apk_pivots = [
                {"label": "Google Play listing", "url": f"https://play.google.com/store/apps/details?id={quote(pkg)}"},
                *pivot_links,
            ]
            if apk_res.get("compromised"):
                findings.append(
                    {
                        "collector": "hudson_rock_apk",
                        "category": "infostealer",
                        "severity": "critical" if apk_res.get("users_compromised", 0) >= 10 else "high",
                        "title": (
                            f"Compromised Android App Users Detected for '{pkg}' "
                            f"(users={apk_res.get('users_compromised', 0)}, employees={apk_res.get('employees_compromised', 0)})"
                        ),
                        "entity_type": "apk",
                        "normalized_value": pkg,
                        "source_url": "https://www.hudsonrock.com/cavaliergpt",
                        "confidence": "verified",
                        "evidence": {
                            "users_compromised": apk_res.get("users_compromised", 0),
                            "employees_compromised": apk_res.get("employees_compromised", 0),
                            "stealer_families": self._format_stealer_families(apk_res.get("stealer_families"))[:8],
                            "pivot_links": apk_pivots,
                        },
                    }
                )
            else:
                findings.append(
                    {
                        "collector": "hudson_rock_apk",
                        "category": "infostealer",
                        "severity": "info",
                        "title": f"Android App Infostealer Check Clean for '{pkg}' (0 Compromised Users Reported)",
                        "entity_type": "apk",
                        "normalized_value": pkg,
                        "source_url": "https://www.hudsonrock.com/free-tools",
                        "confidence": "verified",
                        "evidence": {"package_hints": [pkg], "pivot_links": apk_pivots},
                    }
                )
            return {"mode": selected, "query": pkg, "result": apk_res, "findings": findings}

        if selected == "technology":
            tech_res = await self.query_hudson_rock_technology(raw)
            tech = tech_res.get("technology") or raw
            companies = tech_res.get("companies") or []
            findings.append(
                {
                    "collector": "hudson_rock_tech",
                    "category": "attack_surface",
                    "severity": "info",
                    "title": (
                        f"Technology Profiler '{tech}': {tech_res.get('matches_count', len(companies))} Exposed Infrastructure Match(es)"
                        if companies
                        else f"Technology Profiler '{tech}' — Open Hudson Rock Free Tools / CavalierGPT for Live Footprint"
                    ),
                    "entity_type": "technology",
                    "normalized_value": tech,
                    "source_url": "https://www.hudsonrock.com/free-tools",
                    "confidence": "verified" if companies else "possible",
                    "evidence": {
                        "companies": companies[:15],
                        "details": (
                            f"Matched {len(companies)} domains exposing '{tech}' across infostealer URL telemetry."
                            if companies
                            else "Use the Hudson Rock Technology Profiler pivot below for interactive enterprise technology discovery (webmail, citrix, adfs, sso)."
                        ),
                        "pivot_links": pivot_links,
                    },
                }
            )
            return {"mode": selected, "query": tech, "result": tech_res, "findings": findings}

        # email, username, or ip
        if selected == "ip":
            clean = validate_public_ip(raw)
            display = clean
        else:
            clean = raw.lower()
            display = mask_sensitive(clean, "email") if (redact and selected == "email") else clean
        hr_res = await self.query_hudson_rock(clean, selected)
        if hr_res.get("compromised"):
            parts = []
            if hr_res.get("stealer_records"):
                parts.append(f"stealers={hr_res['stealer_records']}")
            if hr_res.get("employees_compromised"):
                parts.append(f"employees={hr_res['employees_compromised']}")
            if hr_res.get("users_compromised"):
                parts.append(f"users={hr_res['users_compromised']}")
            if hr_res.get("third_party_employees"):
                parts.append(f"third_party_staff={hr_res['third_party_employees']}")
            findings.append(
                {
                    "collector": "hudson_rock",
                    "category": "infostealer",
                    "severity": "critical",
                    "title": (
                        f"Infostealer Malware Compromise Telemetry Detected for {selected} "
                        f"({', '.join(parts) or 'compromise telemetry matched'})"
                    ),
                    "entity_type": selected,
                    "normalized_value": display,
                    "source_url": "https://www.hudsonrock.com/cavaliergpt",
                    "confidence": "verified",
                    "evidence": {
                        "stealers_count": hr_res.get("stealer_records", 0),
                        "affected_machines": hr_res.get("affected_machines") or [],
                        "stealer_families": self._format_stealer_families(hr_res.get("stealer_families"))[:8],
                        "urls": (hr_res.get("urls") or [u for s in (hr_res.get("stealers") or []) for u in (s.get("top_logins") or [])])[:10],
                        "pivot_links": pivot_links,
                    },
                }
            )
        else:
            findings.append(
                {
                    "collector": "hudson_rock",
                    "category": "infostealer",
                    "severity": "info",
                    "title": f"Hudson Rock Infostealer Check Clean for {selected} '{display}'",
                    "entity_type": selected,
                    "normalized_value": display,
                    "source_url": "https://www.hudsonrock.com/cavaliergpt",
                    "confidence": "verified",
                    "evidence": {"pivot_links": pivot_links},
                }
            )
        return {"mode": selected, "query": display, "result": hr_res, "findings": findings}

    # --- 2. CISA KEV Catalog (FREE Actively Exploited CVE Cross-Reference) ---

    async def get_cisa_kev_index(self) -> Dict[str, Dict[str, Any]]:
        """Download and cache CISA Known Exploited Vulnerabilities catalog (6-hour TTL)."""
        cache_key = "cisa_kev:catalog"

        async def _load() -> Dict[str, Dict[str, Any]]:
            cb = self.circuits.get("cisa_kev")

            async def _req() -> Dict[str, Dict[str, Any]]:
                async with httpx.AsyncClient(timeout=max(self.timeout, 15.0)) as client:
                    resp = await client.get(self.kev_url, headers={"User-Agent": "Oranfe/1.1"})
                    resp.raise_for_status()
                    raw = resp.json() or {}
                    idx: Dict[str, Dict[str, Any]] = {}
                    for v in raw.get("vulnerabilities", []):
                        cve_id = str(v.get("cveID", "")).upper()
                        if cve_id:
                            idx[cve_id] = {
                                "cve_id": cve_id,
                                "vendor": v.get("vendorProject"),
                                "product": v.get("product"),
                                "name": v.get("vulnerabilityName"),
                                "date_added": v.get("dateAdded"),
                                "due_date": v.get("dueDate"),
                                "ransomware_use": v.get("knownRansomwareCampaignUse"),
                                "required_action": v.get("requiredAction"),
                            }
                    return idx

            return await cb.call(_req)

        try:
            idx, _ = await self.cache.get_or_load(cache_key, _load, ttl=21600)
            return idx
        except Exception as exc:
            logger.warning(f"CISA KEV fetch degraded: {exc}")
            return {}

    async def check_cisa_kev(self, cves: List[str]) -> Dict[str, Any]:
        """Match a list of CVE IDs against CISA's Known Exploited Vulnerabilities catalog."""
        clean_cves = sorted({str(c).strip().upper() for c in (cves or []) if str(c).strip()})
        if not clean_cves:
            return {"provider": "cisa_kev", "status": "clean", "matched_count": 0, "matches": []}
        index = await self.get_cisa_kev_index()
        if not index:
            return {"provider": "cisa_kev", "status": "unavailable", "matched_count": 0, "matches": []}
        matches = [index[c] for c in clean_cves if c in index]
        return {
            "provider": "cisa_kev",
            "status": "actively_exploited" if matches else "clean",
            "matched_count": len(matches),
            "matches": matches,
            "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        }

    # --- 3. Ransomware.live Victim Leak-Site Monitor (FREE) ---

    async def query_ransomware_live(self, keyword: str) -> Dict[str, Any]:
        """Check whether an organization name or brand domain appears on ransomware extortion leak sites."""
        full = (keyword or "").strip().lower().rstrip(".")
        if is_reserved_test_domain(full):
            return {
                "provider": "ransomware_live",
                "status": "skipped",
                "reason": "reserved_test_domain",
                "victims": [],
            }
        term = full.split(".")[0] if "." in full else full
        domain = full if "." in full else ""
        if len(term) < 3:
            return {"provider": "ransomware_live", "status": "skipped", "victims": []}

        cache_key = f"ransomware_live:{full}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("ransomware_live")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"{self.ransomware_base}/searchvictims/{quote(term)}",
                        headers={"User-Agent": "Oranfe/1.1", "Accept": "application/json"},
                    )
                    if resp.status_code == 404:
                        return {"provider": "ransomware_live", "status": "clean", "victims": []}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "ransomware_live", "status": "degraded", "victims": []}
                    raw = resp.json()
                    items = raw if isinstance(raw, list) else (raw.get("victims") or [])
                    # Verify every upstream hit; the search endpoint is only a substring match.
                    victims = classify_ransomware_victims(items[:200], domain, term)[:15]
                    return {
                        "provider": "ransomware_live",
                        "status": "matched" if victims else "clean",
                        "victims_count": len(victims),
                        "victims": victims,
                        "source_url": f"https://www.ransomware.live/?q={quote(term)}",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception as exc:
            return {"provider": "ransomware_live", "status": "unavailable", "victims": [], "error": str(exc)}

    # --- 4. AlienVault OTX (FREE public pulses + optional OTX_API_KEY) ---

    async def query_alienvault_otx(self, indicator: str, kind: str) -> Dict[str, Any]:
        section_map = {"ip": "IPv4", "domain": "domain", "sha256": "file"}
        if kind not in section_map:
            return {"provider": "alienvault_otx", "status": "unsupported"}
        if kind == "domain" and is_reserved_test_domain(indicator):
            return {
                "provider": "alienvault_otx",
                "status": "skipped",
                "reason": "reserved_test_domain",
                "pulse_count": 0,
                "pulses": [],
            }
        sec = section_map[kind]
        cache_key = f"otx:{sec}:{indicator}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("alienvault_otx")

            async def _req() -> Dict[str, Any]:
                headers = {"User-Agent": "Oranfe/1.1"}
                if self.otx_key:
                    headers["X-OTX-API-KEY"] = self.otx_key
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://otx.alienvault.com/api/v1/indicators/{sec}/{quote(indicator)}/general",
                        headers=headers,
                    )
                    if resp.status_code == 404:
                        return {"provider": "alienvault_otx", "status": "clean", "pulse_count": 0, "pulses": []}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "alienvault_otx", "status": "degraded", "pulse_count": 0}
                    raw = resp.json() or {}
                    pinfo = raw.get("pulse_info") or {}
                    pulses = pinfo.get("pulses") or []
                    count = int(pinfo.get("count", len(pulses)) or 0)
                    tags = sorted(
                        {t for p in pulses[:10] for t in (p.get("tags") or [])}
                    )[:15]
                    return {
                        "provider": "alienvault_otx",
                        "status": "flagged" if count > 0 else "clean",
                        "pulse_count": count,
                        "reputation": raw.get("reputation", 0),
                        "tags": tags,
                        "pulses": [
                            {"name": p.get("name"), "created": p.get("created"), "adversary": p.get("adversary")}
                            for p in pulses[:8]
                        ],
                        "source_url": f"https://otx.alienvault.com/indicator/{sec.lower()}/{indicator}",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "alienvault_otx", "status": "unavailable", "pulse_count": 0, "error": str(exc)}

    # --- 5. abuse.ch URLhaus & ThreatFox (Malware, Botnet & C2 IOCs) ---

    async def query_abusech_urlhaus(self, indicator: str, kind: str) -> Dict[str, Any]:
        cache_key = f"urlhaus:{kind}:{indicator}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("abusech_urlhaus")

            async def _req() -> Dict[str, Any]:
                headers = {"User-Agent": "Oranfe/1.1"}
                if self.abusech_key:
                    headers["Auth-Key"] = self.abusech_key
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    if kind == "sha256":
                        resp = await client.post(
                            "https://urlhaus-api.abuse.ch/v1/payload/",
                            data={"sha256_hash": indicator},
                            headers=headers,
                        )
                    else:
                        resp = await client.post(
                            "https://urlhaus-api.abuse.ch/v1/host/",
                            data={"host": indicator},
                            headers=headers,
                        )
                    if resp.status_code in (401, 403) and not self.abusech_key:
                        return {
                            "provider": "abusech_urlhaus",
                            "status": "not_configured",
                            "matches": 0,
                            "note": "abuse.ch requires a free Auth-Key (set ABUSECH_AUTH_KEY from https://auth.abuse.ch/).",
                        }
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "abusech_urlhaus", "status": "degraded", "matches": 0}
                    raw = resp.json() or {}
                    qstatus = raw.get("query_status")
                    if str(qstatus or "").lower() in ("unauthorized", "invalid_api_key", "no_auth_key") and not self.abusech_key:
                        return {
                            "provider": "abusech_urlhaus",
                            "status": "not_configured",
                            "matches": 0,
                            "note": "abuse.ch requires a free Auth-Key (set ABUSECH_AUTH_KEY from https://auth.abuse.ch/).",
                        }
                    if qstatus != "ok":
                        return {"provider": "abusech_urlhaus", "status": "clean", "matches": 0}
                    urls = raw.get("urls") or []
                    return {
                        "provider": "abusech_urlhaus",
                        "status": "malicious",
                        "matches": len(urls) or 1,
                        "signature": raw.get("signature"),
                        "blacklists": raw.get("blacklists", {}),
                        "sample_urls": [u.get("url") for u in urls[:8]],
                        "source_url": raw.get("urlhaus_reference") or f"https://urlhaus.abuse.ch/browse.php?search={quote(indicator)}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "abusech_urlhaus", "status": "unavailable", "matches": 0, "error": str(exc)}

    async def query_abusech_threatfox(self, indicator: str) -> Dict[str, Any]:
        cache_key = f"threatfox:{indicator}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("abusech_threatfox")

            async def _req() -> Dict[str, Any]:
                headers = {"User-Agent": "Oranfe/1.1"}
                if self.abusech_key:
                    headers["Auth-Key"] = self.abusech_key
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.post(
                        "https://threatfox-api.abuse.ch/api/v1/",
                        json={"query": "search_ioc", "search_term": indicator},
                        headers=headers,
                    )
                    if resp.status_code in (401, 403) and not self.abusech_key:
                        return {
                            "provider": "abusech_threatfox",
                            "status": "not_configured",
                            "iocs": [],
                            "note": "abuse.ch requires a free Auth-Key (set ABUSECH_AUTH_KEY from https://auth.abuse.ch/).",
                        }
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "abusech_threatfox", "status": "degraded", "iocs": []}
                    raw = resp.json() or {}
                    qstatus = raw.get("query_status")
                    if str(qstatus or "").lower() in ("unauthorized", "invalid_api_key", "no_auth_key") and not self.abusech_key:
                        return {
                            "provider": "abusech_threatfox",
                            "status": "not_configured",
                            "iocs": [],
                            "note": "abuse.ch requires a free Auth-Key (set ABUSECH_AUTH_KEY from https://auth.abuse.ch/).",
                        }
                    if qstatus != "ok":
                        return {"provider": "abusech_threatfox", "status": "clean", "iocs": []}
                    items = raw.get("data") or []
                    return {
                        "provider": "abusech_threatfox",
                        "status": "malicious" if items else "clean",
                        "matches": len(items),
                        "iocs": [
                            {
                                "ioc": i.get("ioc"),
                                "threat_type": i.get("threat_type"),
                                "malware": i.get("malware_printable"),
                                "confidence": i.get("confidence_level"),
                                "first_seen": i.get("first_seen"),
                            }
                            for i in items[:10]
                        ],
                        "source_url": f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{quote(indicator)}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "abusech_threatfox", "status": "unavailable", "iocs": [], "error": str(exc)}

    # --- 6. GreyNoise Community API (FREE IP Scanner / Noise / Malicious Classifier) ---

    async def query_greynoise_community(self, ip: str) -> Dict[str, Any]:
        clean_ip = validate_public_ip(ip)
        cache_key = f"greynoise:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("greynoise")

            async def _req() -> Dict[str, Any]:
                headers = {"User-Agent": "Oranfe/1.1", "Accept": "application/json"}
                if self.greynoise_key:
                    headers["key"] = self.greynoise_key
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://api.greynoise.io/v3/community/{clean_ip}",
                        headers=headers,
                    )
                    if resp.status_code == 404:
                        return {"provider": "greynoise", "status": "not_observed", "noise": False, "riot": False}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "greynoise", "status": "degraded"}
                    raw = resp.json() or {}
                    return {
                        "provider": "greynoise",
                        "status": raw.get("classification", "observed"),
                        "noise": bool(raw.get("noise")),
                        "riot": bool(raw.get("riot")),
                        "classification": raw.get("classification"),
                        "name": raw.get("name"),
                        "last_seen": raw.get("last_seen"),
                        "source_url": raw.get("link") or f"https://viz.greynoise.io/ip/{clean_ip}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "greynoise", "status": "unavailable", "error": str(exc)}

    # --- 7. RIPEstat BGP/ASN + Passive DNSBL Blacklist Check (FREE) ---

    async def query_ripestat_bgp(self, ip: str) -> Dict[str, Any]:
        clean_ip = validate_public_ip(ip)
        cache_key = f"ripestat:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("ripestat")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://stat.ripe.net/data/network-info/data.json",
                        params={"resource": clean_ip},
                        headers={"User-Agent": "Oranfe/1.1"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "ripestat", "status": "degraded"}
                    data = (resp.json() or {}).get("data") or {}
                    return {
                        "provider": "ripestat",
                        "status": "ok",
                        "asns": data.get("asns", []),
                        "prefix": data.get("prefix"),
                        "source_url": f"https://stat.ripe.net/{clean_ip}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=3600)
            return dict(data)
        except Exception as exc:
            return {"provider": "ripestat", "status": "unavailable", "error": str(exc)}

    async def query_dnsbl(self, ip: str) -> Dict[str, Any]:
        clean_ip = validate_public_ip(ip)
        cache_key = f"dnsbl:{clean_ip}"
        data, _ = await self.cache.get_or_load(
            cache_key, lambda: asyncio.to_thread(_query_dnsbl_sync, clean_ip, 2.5), ttl=600
        )
        return {"provider": "dnsbl", **data}

    # --- 8. VirusTotal v3 (Optional VIRUSTOTAL_API_KEY) ---

    async def query_virustotal(self, indicator: str, kind: str) -> Dict[str, Any]:
        if not self.vt_key:
            return {"provider": "virustotal", "status": "not_configured"}
        ep_map = {"ip": "ip_addresses", "domain": "domains", "sha256": "files"}
        if kind not in ep_map:
            return {"provider": "virustotal", "status": "unsupported"}
        ep = ep_map[kind]
        cache_key = f"vt3:{ep}:{indicator}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("virustotal")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://www.virustotal.com/api/v3/{ep}/{quote(indicator)}",
                        headers={"x-apikey": self.vt_key, "User-Agent": "Oranfe/1.1"},
                    )
                    if resp.status_code == 404:
                        return {"provider": "virustotal", "status": "not_found", "malicious": 0}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "virustotal", "status": "degraded", "http_status": resp.status_code}
                    attrs = ((resp.json() or {}).get("data") or {}).get("attributes") or {}
                    stats = attrs.get("last_analysis_stats") or {}
                    mal = int(stats.get("malicious", 0) or 0)
                    susp = int(stats.get("suspicious", 0) or 0)
                    gui_map = {"ip": "ip-address", "domain": "domain", "sha256": "file"}
                    gti = attrs.get("gti_assessment") or {}
                    gti_out: Dict[str, Any] = {}
                    if isinstance(gti, dict) and gti:
                        verdict = (gti.get("verdict") or {}).get("value") if isinstance(gti.get("verdict"), dict) else gti.get("verdict")
                        severity = (gti.get("severity") or {}).get("value") if isinstance(gti.get("severity"), dict) else gti.get("severity")
                        score = (gti.get("threat_score") or {}).get("value") if isinstance(gti.get("threat_score"), dict) else gti.get("threat_score")
                        gti_out = {
                            "verdict": str(verdict or "").replace("VERDICT_", "").lower(),
                            "severity": str(severity or "").replace("SEVERITY_", "").lower(),
                            "threat_score": score if isinstance(score, (int, float)) else None,
                            "description": str(gti.get("description") or "")[:300],
                        }
                    return {
                        "gti": gti_out,
                        "categories": sorted({str(v) for v in (attrs.get("categories") or {}).values()})[:8],
                        "provider": "virustotal",
                        "status": "malicious" if mal > 0 else "suspicious" if susp > 0 else "clean",
                        "malicious": mal,
                        "suspicious": susp,
                        "harmless": int(stats.get("harmless", 0) or 0),
                        "reputation": attrs.get("reputation", 0),
                        "source_url": f"https://www.virustotal.com/gui/{gui_map[kind]}/{indicator}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "virustotal", "status": "unavailable", "error": str(exc)}

    # --- 9. AbuseIPDB v2 (Optional ABUSEIPDB_API_KEY) ---

    async def query_abuseipdb(self, ip: str) -> Dict[str, Any]:
        if not self.abuseipdb_key:
            return {"provider": "abuseipdb", "status": "not_configured"}
        clean_ip = validate_public_ip(ip)
        cache_key = f"abuseipdb:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("abuseipdb")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://api.abuseipdb.com/api/v2/check",
                        params={"ipAddress": clean_ip, "maxAgeInDays": "90"},
                        headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "abuseipdb", "status": "degraded"}
                    d = (resp.json() or {}).get("data") or {}
                    score = int(d.get("abuseConfidenceScore", 0) or 0)
                    return {
                        "provider": "abuseipdb",
                        "status": "malicious" if score >= 50 else "suspicious" if score > 0 else "clean",
                        "abuse_confidence_score": score,
                        "total_reports": int(d.get("totalReports", 0) or 0),
                        "isp": d.get("isp"),
                        "usage_type": d.get("usageType"),
                        "is_tor": bool(d.get("isTor")),
                        "source_url": f"https://www.abuseipdb.com/check/{clean_ip}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "abuseipdb", "status": "unavailable", "error": str(exc)}

    # --- 10. Censys Search v2 (Optional CENSYS_API_ID + CENSYS_API_SECRET) ---

    async def query_censys_host(self, ip: str) -> Dict[str, Any]:
        if not (self.censys_id and self.censys_secret):
            return {"provider": "censys", "status": "not_configured"}
        clean_ip = validate_public_ip(ip)
        cache_key = f"censys:{clean_ip}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("censys")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://search.censys.io/api/v2/hosts/{clean_ip}",
                        auth=(self.censys_id, self.censys_secret),
                        headers={"Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "censys", "status": "degraded"}
                    res = (resp.json() or {}).get("result") or {}
                    services = [
                        {"port": s.get("port"), "service_name": s.get("service_name")}
                        for s in (res.get("services") or [])[:25]
                    ]
                    return {
                        "provider": "censys",
                        "status": "ok",
                        "services_count": len(services),
                        "services": services,
                        "autonomous_system": res.get("autonomous_system"),
                        "source_url": f"https://search.censys.io/hosts/{clean_ip}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1200)
            return dict(data)
        except Exception as exc:
            return {"provider": "censys", "status": "unavailable", "error": str(exc)}

    # --- 11. SecurityTrails Passive DNS & Subdomains (Optional SECURITYTRAILS_API_KEY) ---

    async def query_securitytrails(self, domain: str) -> Dict[str, Any]:
        if not self.securitytrails_key:
            return {"provider": "securitytrails", "status": "not_configured"}
        clean = validate_domain(domain)
        cache_key = f"sectrails:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("securitytrails")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://api.securitytrails.com/v1/domain/{clean}/subdomains",
                        headers={"APIKEY": self.securitytrails_key, "Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "securitytrails", "status": "degraded"}
                    raw = resp.json() or {}
                    subs = [f"{s}.{clean}" for s in (raw.get("subdomains") or [])[:80]]
                    return {
                        "provider": "securitytrails",
                        "status": "ok",
                        "subdomain_count": int(raw.get("subdomain_count", len(subs)) or len(subs)),
                        "subdomains": subs,
                        "source_url": f"https://securitytrails.com/domain/{clean}/dns",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception as exc:
            return {"provider": "securitytrails", "status": "unavailable", "error": str(exc)}

    # --- 12. LeakCheck & DeHashed (Optional Keyed Credential Leak Enrichment — Always Redacted!) ---

    async def query_leakcheck(self, indicator: str, kind: str = "email") -> Dict[str, Any]:
        if not self.leakcheck_key:
            return {"provider": "leakcheck", "status": "not_configured", "sources": []}
        cache_key = f"leakcheck:{kind}:{indicator.lower()}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("leakcheck")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"https://leakcheck.io/api/v2/query/{quote(indicator)}",
                        params={"type": kind},
                        headers={"X-API-Key": self.leakcheck_key, "Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "leakcheck", "status": "degraded", "sources": []}
                    raw = resp.json() or {}
                    results = raw.get("result") or []
                    sources = sorted(
                        {
                            (r.get("source") or {}).get("name", "Unknown")
                            for r in results
                            if isinstance(r, dict)
                        }
                    )
                    fields = sorted(
                        {
                            fld
                            for r in results
                            if isinstance(r, dict)
                            for fld in (r.get("fields") or [])
                        }
                    )
                    sample_staff_emails = sorted(
                        {
                            mask_sensitive(str(r.get("email")).strip().lower(), "email")
                            for r in results
                            if isinstance(r, dict) and r.get("email") and "@" in str(r.get("email"))
                        }
                    )[:20]
                    compromised_names = sorted(
                        {
                            str(
                                r.get("name")
                                or f"{r.get('first_name') or ''} {r.get('last_name') or ''}"
                            ).strip()
                            for r in results
                            if isinstance(r, dict)
                            and str(
                                r.get("name")
                                or f"{r.get('first_name') or ''} {r.get('last_name') or ''}"
                            ).strip()
                        }
                    )[:20]
                    usernames = sorted(
                        {
                            str(r.get("username")).strip()
                            for r in results
                            if isinstance(r, dict) and r.get("username")
                        }
                    )[:20]
                    return {
                        "provider": "leakcheck",
                        "status": "exposed" if results else "clean",
                        "found": int(raw.get("found", len(results)) or 0),
                        "sources": sources[:25],
                        "exposed_fields": fields[:15],
                        "sample_staff_emails": sample_staff_emails,
                        "compromised_names": compromised_names,
                        "usernames": usernames,
                        "source_url": "https://leakcheck.io/",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "leakcheck", "status": "unavailable", "sources": [], "error": str(exc)}

    async def query_dehashed(self, indicator: str, kind: str = "email") -> Dict[str, Any]:
        if not (self.dehashed_email and self.dehashed_key):
            return {"provider": "dehashed", "status": "not_configured", "databases": []}
        cache_key = f"dehashed:{kind}:{indicator.lower()}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("dehashed")

            async def _req() -> Dict[str, Any]:
                query_prefix = "email" if kind == "email" else "domain" if kind == "domain" else "username"
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://api.dehashed.com/search",
                        params={"query": f"{query_prefix}:{indicator}", "size": 50},
                        auth=(self.dehashed_email, self.dehashed_key),
                        headers={"Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "dehashed", "status": "degraded", "databases": []}
                    raw = resp.json() or {}
                    entries = raw.get("entries") or []
                    dbs = sorted({str(e.get("database_name") or "Unknown") for e in entries})
                    pw_records = sum(1 for e in entries if e.get("password") or e.get("hashed_password"))
                    has_password_exposure = pw_records > 0
                    sample_staff_emails = sorted(
                        {
                            mask_sensitive(str(e.get("email")).strip().lower(), "email")
                            for e in entries
                            if e.get("email") and "@" in str(e.get("email"))
                        }
                    )[:20]
                    compromised_names = sorted(
                        {
                            str(e.get("name")).strip()
                            for e in entries
                            if e.get("name") and len(str(e.get("name")).strip()) >= 3
                        }
                    )[:20]
                    usernames = sorted(
                        {
                            str(e.get("username")).strip()
                            for e in entries
                            if e.get("username")
                        }
                    )[:20]
                    # NEVER return plaintext passwords — strictly masked emails, names, counts & database names!
                    return {
                        "provider": "dehashed",
                        "status": "exposed" if entries else "clean",
                        "total": int(raw.get("total", len(entries)) or 0),
                        "databases": dbs[:25],
                        "sample_staff_emails": sample_staff_emails,
                        "compromised_names": compromised_names,
                        "usernames": usernames,
                        "password_records_count": pw_records,
                        "password_material_exposed": has_password_exposure,
                        "source_url": "https://dehashed.com/",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            return {"provider": "dehashed", "status": "unavailable", "databases": [], "error": str(exc)}

    # --- Unified Multi-Feed Enrichment Entrypoint ---

    async def enrich_indicator(
        self, indicator: str, *, kind: Optional[str] = None, redact: bool = True
    ) -> Dict[str, Any]:
        """Fan out across all applicable OSINT & threat-intel feeds for an IP, domain, email, SHA-256, or username."""
        detected = kind or detect_indicator_type(indicator)
        if detected == "ip":
            clean = validate_public_ip(indicator)
        elif detected == "domain":
            clean = validate_domain(indicator)
        else:
            clean = (indicator or "").strip()

        display = mask_sensitive(clean, detected) if (redact and detected == "email") else clean
        feeds: Dict[str, Any] = {}
        findings: List[Dict[str, Any]] = []

        if detected == "ip":
            hr, otx, urlh, tf, gn, ripe, dnsbl, vt, aip, cen = await asyncio.gather(
                self.query_hudson_rock(clean, "ip"),
                self.query_alienvault_otx(clean, "ip"),
                self.query_abusech_urlhaus(clean, "host"),
                self.query_abusech_threatfox(clean),
                self.query_greynoise_community(clean),
                self.query_ripestat_bgp(clean),
                self.query_dnsbl(clean),
                self.query_virustotal(clean, "ip"),
                self.query_abuseipdb(clean),
                self.query_censys_host(clean),
            )
            feeds = {
                "hudson_rock": hr,
                "alienvault_otx": otx,
                "abusech_urlhaus": urlh,
                "abusech_threatfox": tf,
                "greynoise": gn,
                "ripestat_bgp": ripe,
                "dnsbl": dnsbl,
                "virustotal": vt,
                "abuseipdb": aip,
                "censys": cen,
            }
        elif detected == "domain":
            hr, hr_urls, rl, otx, urlh, tf, vt, st, lc, dh = await asyncio.gather(
                self.query_hudson_rock(clean, "domain"),
                self.query_hudson_rock_urls(clean),
                self.query_ransomware_live(clean),
                self.query_alienvault_otx(clean, "domain"),
                self.query_abusech_urlhaus(clean, "host"),
                self.query_abusech_threatfox(clean),
                self.query_virustotal(clean, "domain"),
                self.query_securitytrails(clean),
                self.query_leakcheck(clean, "domain"),
                self.query_dehashed(clean, "domain"),
            )
            feeds = {
                "hudson_rock": hr,
                "hudson_rock_urls": hr_urls,
                "ransomware_live": rl,
                "alienvault_otx": otx,
                "abusech_urlhaus": urlh,
                "abusech_threatfox": tf,
                "virustotal": vt,
                "securitytrails": st,
                "leakcheck": lc,
                "dehashed": dh,
            }
        elif detected == "email":
            hr, lc, dh = await asyncio.gather(
                self.query_hudson_rock(clean, "email"),
                self.query_leakcheck(clean, "email"),
                self.query_dehashed(clean, "email"),
            )
            feeds = {"hudson_rock": hr, "leakcheck": lc, "dehashed": dh}
        elif detected == "sha256":
            otx, urlh, tf, vt = await asyncio.gather(
                self.query_alienvault_otx(clean, "sha256"),
                self.query_abusech_urlhaus(clean, "sha256"),
                self.query_abusech_threatfox(clean),
                self.query_virustotal(clean, "sha256"),
            )
            feeds = {
                "alienvault_otx": otx,
                "abusech_urlhaus": urlh,
                "abusech_threatfox": tf,
                "virustotal": vt,
            }
        else:  # username
            hr, lc, dh = await asyncio.gather(
                self.query_hudson_rock(clean, "username"),
                self.query_leakcheck(clean, "username"),
                self.query_dehashed(clean, "username"),
            )
            feeds = {"hudson_rock": hr, "leakcheck": lc, "dehashed": dh}

        # Normalize high-signal findings from all returned feeds
        hr_data = feeds.get("hudson_rock") or {}
        hr_urls_data = feeds.get("hudson_rock_urls") or {}
        if hr_data.get("compromised"):
            merged_urls = list(hr_data.get("urls") or [])
            for u in (hr_urls_data.get("employees_urls") or [])[:8] + (hr_urls_data.get("clients_urls") or [])[:8]:
                if u not in merged_urls:
                    merged_urls.append(u)
            hr_ev = dict(hr_data)
            if merged_urls:
                hr_ev["urls"] = merged_urls[:12]
            metric_parts = []
            if hr_data.get("stealer_records"):
                metric_parts.append(f"stealers={hr_data['stealer_records']}")
            if hr_data.get("employees_compromised"):
                metric_parts.append(f"employees={hr_data['employees_compromised']}")
            if hr_data.get("users_compromised"):
                metric_parts.append(f"users={hr_data['users_compromised']}")
            if hr_data.get("third_party_employees"):
                metric_parts.append(f"third_party_staff={hr_data['third_party_employees']}")
            metric_summary = ", ".join(metric_parts) or "compromise telemetry matched"
            findings.append(
                {
                    "collector": "hudson_rock",
                    "category": "infostealer",
                    "severity": "critical",
                    "title": f"Infostealer Malware Compromise Telemetry Detected via Hudson Rock ({metric_summary})",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": hr_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": hr_ev,
                }
            )
        if hr_urls_data.get("employees_urls") or hr_urls_data.get("clients_urls"):
            all_hr_urls = (hr_urls_data.get("employees_urls") or [])[:10] + (hr_urls_data.get("clients_urls") or [])[:10]
            findings.append(
                {
                    "collector": "hudson_rock_urls",
                    "category": "attack_surface",
                    "severity": "high" if hr_urls_data.get("employees_urls") else "medium",
                    "title": f"Infostealer Logs Exposed {hr_urls_data.get('total_urls', len(all_hr_urls))} Corporate / Client URL(s) on '{display}'",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": hr_urls_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": {
                        "urls": all_hr_urls[:12],
                        "employees_urls": (hr_urls_data.get("employees_urls") or [])[:8],
                        "clients_urls": (hr_urls_data.get("clients_urls") or [])[:8],
                    },
                }
            )

        rl_data = feeds.get("ransomware_live") or {}
        if rl_data.get("victims"):
            attrs = ransomware_finding_attrs(rl_data["victims"])
            findings.append(
                {
                    "collector": "ransomware_live",
                    "category": "ransomware_leak",
                    "severity": attrs["severity"],
                    "title": f"{attrs['qualifier']} ({len(rl_data['victims'])} match(es))",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": rl_data.get("source_url"),
                    "confidence": attrs["confidence"],
                    "evidence": {"victims": rl_data["victims"][:10]},
                }
            )

        otx_data = feeds.get("alienvault_otx") or {}
        if otx_data.get("pulse_count", 0) > 0:
            cnt = otx_data["pulse_count"]
            findings.append(
                {
                    "collector": "alienvault_otx",
                    "category": "threat_intel",
                    "severity": otx_severity(cnt, otx_data.get("reputation", 0)),
                    "title": f"Indicator Referenced in {cnt} AlienVault OTX Threat Pulse(s)",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": otx_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": {"pulse_count": cnt, "tags": otx_data.get("tags", []), "pulses": otx_data.get("pulses", [])[:5]},
                }
            )

        urlh_data = feeds.get("abusech_urlhaus") or {}
        if urlh_data.get("status") == "malicious":
            findings.append(
                {
                    "collector": "abusech_urlhaus",
                    "category": "malware_ioc",
                    "severity": "critical",
                    "title": f"Listed on abuse.ch URLhaus for Malware Distribution ({urlh_data.get('matches', 1)} hit(s))",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": urlh_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": urlh_data,
                }
            )

        tf_data = feeds.get("abusech_threatfox") or {}
        if tf_data.get("status") == "malicious":
            findings.append(
                {
                    "collector": "abusech_threatfox",
                    "category": "malware_ioc",
                    "severity": "critical",
                    "title": f"Matched {tf_data.get('matches', 1)} Botnet/C2 IOC(s) on abuse.ch ThreatFox",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": tf_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": tf_data,
                }
            )

        gn_data = feeds.get("greynoise") or {}
        if gn_data.get("classification") == "malicious":
            findings.append(
                {
                    "collector": "greynoise",
                    "category": "threat_intel",
                    "severity": "high",
                    "title": f"GreyNoise Classified IP {display} as Malicious Internet Scanner",
                    "entity_type": "ip",
                    "normalized_value": display,
                    "source_url": gn_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": gn_data,
                }
            )

        dnsbl_data = feeds.get("dnsbl") or {}
        if dnsbl_data.get("listed_zones"):
            zones = ", ".join(z["zone"] for z in dnsbl_data["listed_zones"])
            findings.append(
                {
                    "collector": "dnsbl",
                    "category": "ip_reputation",
                    "severity": "high",
                    "title": f"IP {display} Listed on DNSBL Blacklist(s): {zones}",
                    "entity_type": "ip",
                    "normalized_value": display,
                    "confidence": "verified",
                    "evidence": dnsbl_data,
                }
            )

        vt_data = feeds.get("virustotal") or {}
        if vt_data.get("malicious", 0) > 0:
            findings.append(
                {
                    "collector": "virustotal",
                    "category": "malware_ioc",
                    "severity": "critical" if vt_data["malicious"] >= 3 else "high",
                    "title": f"VirusTotal Flagged {display} ({vt_data['malicious']} malicious / {vt_data.get('suspicious', 0)} suspicious engines)",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": vt_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": vt_data,
                }
            )

        gti_data = vt_data.get("gti") or {}
        gti_verdict = str(gti_data.get("verdict") or "")
        if gti_verdict in ("malicious", "suspicious"):
            gscore = gti_data.get("threat_score")
            findings.append(
                {
                    "collector": "google_threat_intelligence",
                    "category": "malware_ioc",
                    "severity": (
                        "critical"
                        if gti_verdict == "malicious" and isinstance(gscore, (int, float)) and gscore >= 80
                        else "high" if gti_verdict == "malicious" else "medium"
                    ),
                    "title": f"Google Threat Intelligence Verdict for {display}: {gti_verdict.title()}"
                    + (f" (threat score {gscore})" if gscore is not None else ""),
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": vt_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": gti_data,
                }
            )

        aip_data = feeds.get("abuseipdb") or {}
        if aip_data.get("abuse_confidence_score", 0) >= 25:
            score = aip_data["abuse_confidence_score"]
            findings.append(
                {
                    "collector": "abuseipdb",
                    "category": "ip_reputation",
                    "severity": "high" if score >= 50 else "medium",
                    "title": f"AbuseIPDB Confidence Score {score}% ({aip_data.get('total_reports', 0)} reports)",
                    "entity_type": "ip",
                    "normalized_value": display,
                    "source_url": aip_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": aip_data,
                }
            )

        lc_data = feeds.get("leakcheck") or {}
        if lc_data.get("status") == "exposed":
            findings.append(
                {
                    "collector": "leakcheck",
                    "category": "breach",
                    "severity": "high",
                    "title": f"LeakCheck Matched {lc_data.get('found', 0)} Record(s) across {len(lc_data.get('sources', []))} Source(s)",
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": lc_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": lc_data,
                }
            )

        dh_data = feeds.get("dehashed") or {}
        if dh_data.get("status") == "exposed":
            pw_note = (
                f" (including {dh_data.get('password_records_count', 0)} record(s) with password hashes/credentials)"
                if dh_data.get("password_material_exposed")
                else ""
            )
            findings.append(
                {
                    "collector": "dehashed",
                    "category": "breach",
                    "severity": "critical" if dh_data.get("password_material_exposed") else "high",
                    "title": (
                        f"DeHashed Matched {dh_data.get('total', 0)} Staff/Credential Breach Record(s) across "
                        f"{len(dh_data.get('databases', []))} Database(s){pw_note}"
                    ),
                    "entity_type": detected,
                    "normalized_value": display,
                    "source_url": dh_data.get("source_url"),
                    "confidence": "verified",
                    "evidence": dh_data,
                }
            )

        return {
            "indicator": display,
            "indicator_type": detected,
            "feeds_queried": list(feeds.keys()),
            "feeds": feeds,
            "findings_count": len(findings),
            "findings": findings,
        }
