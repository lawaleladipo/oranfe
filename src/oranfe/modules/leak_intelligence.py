"""Unified Email & Bulk Organization Staff Breach Intelligence Engine."""

from __future__ import annotations

import asyncio
import hashlib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache, async_retry
from ..core.security import safe_httpx_get
from ..core.storage import Storage
from ..utils.logger import setup_logger
from .breach_checker import BreachChecker
from .domain_identities import PROVIDER_LABELS, DomainIdentityCollector, present_identities
from .identity_osint import analyze_phone_offline
from .koboguard_bridge import KoboGuardReputationClient
from .people_osint import PeopleAndStaffOSINT
from .pii_secret_scanner import mask_sensitive
from .threat_feeds import is_reserved_test_domain

logger = setup_logger(__name__)

EMAIL_VALID_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}$")


def validate_email(email: str) -> str:
    clean = (email or "").strip().lower()
    if not EMAIL_VALID_RE.match(clean):
        raise ValueError(f"Invalid email address: {email!r}")
    return clean


def _parse_xposedornot_analytics(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Extract per-breach details (site, date, exposed fields, password risk) from XposedOrNot breach-analytics."""
    raw_exposed = payload.get("ExposedBreaches")
    if isinstance(raw_exposed, dict):
        items = raw_exposed.get("breaches_details") or raw_exposed.get("Breaches_Details") or []
    elif isinstance(raw_exposed, list):
        items = raw_exposed
    else:
        items = []

    details: List[Dict[str, Any]] = []
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("breach") or item.get("breachID") or item.get("name") or "").strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        raw_data = item.get("xposed_data") or item.get("exposed_data") or []
        if isinstance(raw_data, str):
            data_classes = [p.strip() for p in re.split(r"[;,]+", raw_data) if p.strip()]
        elif isinstance(raw_data, list):
            data_classes = [str(p).strip() for p in raw_data if str(p).strip()]
        else:
            data_classes = []
        pw_risk = str(item.get("password_risk") or item.get("passwordRisk") or "unknown").strip().lower()
        details.append(
            {
                "breach": name,
                "domain": str(item.get("domain") or "").strip(),
                "breach_date": str(item.get("xposed_date") or item.get("breachedDate") or "").strip(),
                "industry": str(item.get("industry") or "").strip(),
                "password_risk": pw_risk,
                "exposed_data": data_classes,
                "exposed_records": item.get("xposed_records") or item.get("exposedRecords"),
                "details": str(item.get("details") or item.get("exposureDescription") or "").strip()[:360],
            }
        )

    pastes_summary = payload.get("PastesSummary") or {}
    pastes_cnt = 0
    if isinstance(pastes_summary, dict):
        try:
            pastes_cnt = int(pastes_summary.get("cnt") or 0)
        except (TypeError, ValueError):
            pastes_cnt = 0

    return {"breach_details": details, "pastes_count": pastes_cnt}


class LeakIntelligenceEngine:
    """
    Correlates email & staff credential leaks across:
    1. XposedOrNot (free public breach intelligence)
    2. Have I Been Pwned v3 (when HIBP_API_KEY is configured)
    3. Intelligence X (when INTELX_API_KEY is configured)
    4. Oranfe local crawled paste/dark-web leak index
    5. Gravatar passive footprint presence
    """

    def __init__(
        self,
        *,
        storage: Optional[Storage] = None,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
    ):
        self.storage = storage
        self.cache = cache or SingleFlightCache(default_ttl=600)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.timeout = float(config.get("resilience.http_timeout_seconds", 12))
        self.hibp_key = config.get("hibp.api_key", "")
        self.intelx_key = config.get("intelx.api_key", "")
        self.dehashed_email = config.get("feeds.dehashed_email", "")
        self.dehashed_key = config.get("feeds.dehashed_api_key", "")
        self.ipqs_key = config.get("feeds.ipqs_api_key", "")
        self.twilio_sid = config.get("feeds.twilio_account_sid", "")
        self.twilio_token = config.get("feeds.twilio_auth_token", "")
        self.koboguard_rep = KoboGuardReputationClient(cache=self.cache, circuits=self.circuits)
        self.people_osint = PeopleAndStaffOSINT(cache=self.cache, circuits=self.circuits)
        self.domain_identities = DomainIdentityCollector(cache=self.cache, circuits=self.circuits)

    async def _query_leakcheck_public(self, email: str) -> Dict[str, Any]:
        """Free zero-key LeakCheck Public API (returns breach source names + exposed field types, zero plaintext passwords)."""
        clean_em = (email or "").strip().lower()
        if not clean_em or "@" not in clean_em:
            return {"provider": "leakcheck_public", "status": "skipped", "sources": [], "fields": []}
        dom = clean_em.split("@", 1)[1]
        if is_reserved_test_domain(dom):
            return {"provider": "leakcheck_public", "status": "skipped", "sources": [], "fields": []}
        cache_key = f"leakcheck_pub:{clean_em}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("leakcheck_public")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=min(self.timeout, 7.0)) as client:
                    resp = await client.get(
                        "https://leakcheck.io/api/public",
                        params={"check": clean_em},
                        headers={"User-Agent": "Oranfe/1.2", "Accept": "application/json"},
                    )
                    if resp.status_code == 429:
                        return {"provider": "leakcheck_public", "status": "skipped", "sources": [], "fields": []}
                    if resp.status_code >= 500:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "leakcheck_public", "status": "degraded", "sources": [], "fields": []}
                    raw = resp.json() or {}
                    if not raw.get("success") or not int(raw.get("found", 0) or 0):
                        return {"provider": "leakcheck_public", "status": "clean", "found": 0, "sources": [], "fields": []}
                    sources = []
                    for s in (raw.get("sources") or [])[:20]:
                        if isinstance(s, dict) and s.get("name"):
                            dt = str(s.get("date") or "").strip()
                            sources.append(f"{s['name']} ({dt})" if dt else str(s["name"]))
                        elif isinstance(s, str) and s.strip():
                            sources.append(s.strip())
                    fields = [str(f).strip() for f in (raw.get("fields") or [])[:15] if f]
                    return {
                        "provider": "leakcheck_public",
                        "status": "exposed",
                        "found": int(raw.get("found", len(sources)) or len(sources)),
                        "sources": sources,
                        "fields": fields,
                        "source_url": "https://leakcheck.io/",
                    }

            return await cb.call(_req)

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
            out = dict(data)
            out["cache_hit"] = hit
            return out
        except Exception as exc:
            logger.warning(f"LeakCheck Public lookup degraded: {exc}")
            return {"provider": "leakcheck_public", "status": "unavailable", "sources": [], "fields": []}

    async def _query_xposedornot(self, email: str) -> Dict[str, Any]:
        cache_key = f"xon:{email}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("xposedornot")

            async def _req() -> Dict[str, Any]:
                check_url = f"https://api.xposedornot.com/v1/check-email/{quote(email)}"
                analytics_url = f"https://api.xposedornot.com/v1/breach-analytics?email={quote(email)}"
                headers = {"User-Agent": "Oranfe/1.2"}
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    check_resp, analytics_resp = await asyncio.gather(
                        client.get(check_url, headers=headers),
                        client.get(analytics_url, headers=headers),
                        return_exceptions=True,
                    )

                flat: List[str] = []
                breach_details: List[Dict[str, Any]] = []
                pastes_count = 0
                got_any_200 = False
                all_404 = True

                if isinstance(check_resp, httpx.Response):
                    if check_resp.status_code >= 500 or check_resp.status_code == 429:
                        if not (isinstance(analytics_resp, httpx.Response) and analytics_resp.status_code == 200):
                            check_resp.raise_for_status()
                    if check_resp.status_code == 200:
                        got_any_200 = True
                        all_404 = False
                        payload = check_resp.json() or {}
                        for item in payload.get("breaches") or []:
                            if isinstance(item, list):
                                flat.extend(str(x) for x in item if str(x).strip())
                            elif isinstance(item, str) and item.strip():
                                flat.append(item.strip())
                    elif check_resp.status_code != 404:
                        all_404 = False

                if isinstance(analytics_resp, httpx.Response) and analytics_resp.status_code == 200:
                    got_any_200 = True
                    all_404 = False
                    try:
                        parsed = _parse_xposedornot_analytics(analytics_resp.json() or {})
                        breach_details = parsed["breach_details"]
                        pastes_count = parsed["pastes_count"]
                        for d in breach_details:
                            flat.append(d["breach"])
                    except Exception:
                        pass
                elif isinstance(analytics_resp, httpx.Response) and analytics_resp.status_code != 404:
                    all_404 = False

                unique_names = sorted(set(flat))
                if not got_any_200 and all_404:
                    return {
                        "provider": "xposedornot",
                        "status": "clean",
                        "breaches": [],
                        "breach_details": [],
                        "pastes_count": 0,
                    }
                if not got_any_200:
                    return {
                        "provider": "xposedornot",
                        "status": "degraded",
                        "breaches": [],
                        "breach_details": [],
                        "pastes_count": 0,
                    }
                return {
                    "provider": "xposedornot",
                    "status": "exposed" if (unique_names or pastes_count) else "clean",
                    "breaches": unique_names,
                    "breach_details": breach_details,
                    "pastes_count": pastes_count,
                }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=600)
            data = dict(data)
            data["cache_hit"] = hit
            return data
        except Exception as exc:
            logger.warning(f"XposedOrNot lookup degraded: {exc}")
            return {"provider": "xposedornot", "status": "unavailable", "breaches": [], "error": str(exc)}

    async def _query_hibp_v3(self, email: str) -> Dict[str, Any]:
        if not self.hibp_key:
            return {
                "provider": "hibp_v3",
                "status": "not_configured",
                "breaches": [],
                "note": "Set HIBP_API_KEY in .env to enable HIBP v3 breach & paste telemetry.",
            }
        cache_key = f"hibp3:{email}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("hibp_v3")

            async def _req() -> Dict[str, Any]:
                base = (config.get("hibp.base_url") or "https://haveibeenpwned.com/api/v3").rstrip("/")
                headers = {
                    "hibp-api-key": self.hibp_key,
                    "user-agent": "Oranfe/1.0",
                }
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        f"{base}/breachedaccount/{quote(email)}",
                        params={"truncateResponse": "false"},
                        headers=headers,
                    )
                    if resp.status_code == 404:
                        return {"provider": "hibp_v3", "status": "clean", "breaches": []}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {
                            "provider": "hibp_v3",
                            "status": "degraded",
                            "breaches": [],
                            "note": f"HTTP {resp.status_code}",
                        }
                    items = resp.json() or []
                    normalized = [
                        {
                            "name": b.get("Name"),
                            "domain": b.get("Domain"),
                            "breach_date": b.get("BreachDate"),
                            "data_classes": b.get("DataClasses", []),
                            "is_verified": b.get("IsVerified", True),
                        }
                        for b in items
                    ]
                    return {
                        "provider": "hibp_v3",
                        "status": "exposed" if normalized else "clean",
                        "breaches": normalized,
                        "source_url": "https://haveibeenpwned.com/",
                    }

            return await cb.call(
                lambda: async_retry(
                    _req,
                    max_retries=1,
                    retry_if=lambda e: isinstance(e, (httpx.HTTPError, httpx.TimeoutException)),
                )
            )

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
            data = dict(data)
            data["cache_hit"] = hit
            return data
        except Exception as exc:
            logger.warning(f"HIBP v3 lookup degraded: {exc}")
            return {"provider": "hibp_v3", "status": "unavailable", "breaches": [], "error": str(exc)}

    async def _query_intelx(self, email: str) -> Dict[str, Any]:
        if not self.intelx_key:
            return {
                "provider": "intelx",
                "status": "not_configured",
                "records": [],
                "note": "Set INTELX_API_KEY in .env for Intelligence X paste & dark-web records.",
            }
        cache_key = f"intelx:{email}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("intelx")

            async def _req() -> Dict[str, Any]:
                checker = BreachChecker()
                records = await asyncio.to_thread(checker.check_email, email, True)
                return {
                    "provider": "intelx",
                    "status": "exposed" if records else "clean",
                    "records": records,
                    "source_url": "https://intelx.io/",
                }

            return await cb.call(_req)

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
            data = dict(data)
            data["cache_hit"] = hit
            return data
        except Exception as exc:
            logger.warning(f"IntelX lookup degraded: {exc}")
            return {"provider": "intelx", "status": "unavailable", "records": [], "error": str(exc)}

    async def _query_gravatar(self, email: str) -> Dict[str, Any]:
        digest = hashlib.sha256(email.encode("utf-8")).hexdigest()
        cache_key = f"gravatar:{digest}"

        async def _load() -> Dict[str, Any]:
            url = f"https://www.gravatar.com/avatar/{digest}?d=404"
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.head(url, headers={"User-Agent": "Oranfe/1.0"})
                return {
                    "provider": "gravatar",
                    "exists": resp.status_code == 200,
                    "profile_hash": digest,
                    "source_url": f"https://gravatar.com/{digest}" if resp.status_code == 200 else None,
                }

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception:
            return {"provider": "gravatar", "exists": False, "profile_hash": digest}

    async def check_email_exposure(self, email: str, *, redact: bool = True) -> Dict[str, Any]:
        """Run parallel multi-source breach & leak intelligence for an email address."""
        clean_email = validate_email(email)
        domain = clean_email.split("@", 1)[1]
        display_email = mask_sensitive(clean_email, "email") if redact else clean_email

        xon_res, hibp_res, intelx_res, gravatar_res, comb_res, lc_pub_res = await asyncio.gather(
            self._query_xposedornot(clean_email),
            self._query_hibp_v3(clean_email),
            self._query_intelx(clean_email),
            self._query_gravatar(clean_email),
            self._query_proxynova_comb(clean_email, exact_email=clean_email, redact=redact),
            self._query_leakcheck_public(clean_email),
        )

        local_hits = (
            self.storage.search_crawled_leaks(clean_email, limit=20)
            if self.storage
            else []
        )

        findings: List[Dict[str, Any]] = []
        breach_names: List[str] = []

        for bname in xon_res.get("breaches", []):
            breach_names.append(bname)
        xon_details = xon_res.get("breach_details") or []
        detailed_names = set()
        for bd in xon_details[:15]:
            bname = bd.get("breach") or "Unknown Breach"
            detailed_names.add(bname.lower())
            bdate = bd.get("breach_date") or ""
            exposed_data = bd.get("exposed_data") or []
            pw_risk = (bd.get("password_risk") or "unknown").lower()
            has_pw = (
                pw_risk in ("plaintext", "easytocrack")
                or any("password" in dc.lower() for dc in exposed_data)
            )
            date_part = f" ({bdate})" if bdate else ""
            data_part = f" — {', '.join(exposed_data[:4])}" if exposed_data else ""
            ev: Dict[str, Any] = {
                "breach_name": bname,
                "domain": bd.get("domain") or "",
                "breach_date": bdate,
                "exposed_data": exposed_data,
                "password_risk": pw_risk,
                "industry": bd.get("industry") or "",
                "details": bd.get("details") or "",
            }
            if has_pw:
                ev["password_guidance"] = (
                    "Passwords or password hashes were exposed in this breach. Plaintext passwords are not "
                    "served by public OSINT feeds; verify your passwords privately using Tool 01 (Password check) "
                    "and rotate immediately."
                )
            findings.append(
                {
                    "collector": "xposedornot",
                    "category": "breach",
                    "severity": "critical" if pw_risk in ("plaintext", "easytocrack") else "high",
                    "title": f"Leaked in {bname}{date_part}{data_part}",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "confidence": "verified",
                    "evidence": ev,
                }
            )

        remaining_xon = [
            b for b in (xon_res.get("breaches") or []) if b.lower() not in detailed_names
        ]
        if remaining_xon:
            cnt = len(remaining_xon)
            preview = ", ".join(remaining_xon[:6]) + ("…" if cnt > 6 else "")
            findings.append(
                {
                    "collector": "xposedornot",
                    "category": "breach",
                    "severity": "critical" if cnt >= 5 else "high",
                    "title": f"Email Exposed in {cnt} Additional Data Breach(es): {preview}",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "confidence": "verified",
                    "evidence": {
                        "breach_count": cnt,
                        "breaches": remaining_xon[:25],
                        "domain": domain,
                    },
                }
            )

        if (xon_res.get("pastes_count") or 0) > 0:
            pcnt = int(xon_res["pastes_count"])
            findings.append(
                {
                    "collector": "xposedornot",
                    "category": "darkweb_leak",
                    "severity": "high",
                    "title": f"Email Appeared in {pcnt} Public Paste Dump(s)",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "confidence": "verified",
                    "evidence": {"pastes_count": pcnt},
                }
            )

        for b in hibp_res.get("breaches", []):
            bname = b.get("name") or "Unknown Breach"
            breach_names.append(bname)
            has_pw = any("password" in dc.lower() for dc in b.get("data_classes", []))
            findings.append(
                {
                    "collector": "hibp_v3",
                    "category": "breach",
                    "severity": "critical" if has_pw else "high",
                    "title": f"HIBP Breach Exposure: {bname}",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": "https://haveibeenpwned.com/",
                    "confidence": "verified" if b.get("is_verified", True) else "possible",
                    "evidence": b,
                }
            )

        if intelx_res.get("records"):
            findings.append(
                {
                    "collector": "intelx",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": f"Intelligence X Paste / Dark-Web Records ({len(intelx_res['records'])})",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": "https://intelx.io/",
                    "confidence": "verified",
                    "evidence": {"records": intelx_res["records"][:10]},
                }
            )

        if comb_res.get("status") == "exposed":
            breach_names.append("COMB (Compilation of Many Breaches)")
            findings.append(
                {
                    "collector": "proxynova_comb",
                    "category": "breach",
                    "severity": "critical",
                    "title": (
                        f"Email Found in COMB Credential Breach Corpus "
                        f"({comb_res.get('total_records', 1)} record(s), passwords redacted)"
                    ),
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": comb_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": {
                        "breach_name": "COMB (Compilation of Many Breaches)",
                        "total_records": comb_res.get("total_records", 1),
                        "password_records_count": comb_res.get("password_records_count", 0),
                        "password_risk": "plaintext" if comb_res.get("password_records_count") else "unknown",
                        "password_guidance": (
                            "Raw plaintext passwords are never displayed. Check whether your password was exposed "
                            "privately via Tool 01 (Password check) and rotate it everywhere it was reused."
                        ),
                    },
                }
            )

        if lc_pub_res.get("status") == "exposed":
            lc_sources = lc_pub_res.get("sources") or []
            lc_fields = lc_pub_res.get("fields") or []
            for s in lc_sources[:10]:
                breach_names.append(s.split(" (")[0])
            has_pw = any("password" in f.lower() for f in lc_fields)
            findings.append(
                {
                    "collector": "leakcheck_public",
                    "category": "breach",
                    "severity": "critical" if has_pw else "high",
                    "title": (
                        f"LeakCheck Public Matched {lc_pub_res.get('found', len(lc_sources))} Breach Record(s)"
                        + (f" ({', '.join(lc_fields[:4])})" if lc_fields else "")
                    ),
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": lc_pub_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": {
                        "breaches": lc_sources[:20],
                        "exposed_data": lc_fields[:15],
                        "total_records": lc_pub_res.get("found", len(lc_sources)),
                        "password_risk": "exposed" if has_pw else "unknown",
                    },
                }
            )

        if local_hits:
            findings.append(
                {
                    "collector": "crawled_leak_index",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": f"Matched {len(local_hits)} Locally Crawled Paste/Dark-Web Leak(s)",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": local_hits[0].get("url"),
                    "confidence": "verified",
                    "evidence": {
                        "matches": [
                            {
                                "url": h.get("url"),
                                "indicator_type": h.get("indicator_type"),
                                "discovered_at": h.get("discovered_at"),
                            }
                            for h in local_hits[:10]
                        ]
                    },
                }
            )

        if gravatar_res.get("exists"):
            findings.append(
                {
                    "collector": "gravatar",
                    "category": "footprint",
                    "severity": "info",
                    "title": "Public Gravatar Profile Linked to Email",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": gravatar_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": {"profile_hash": gravatar_res.get("profile_hash")},
                }
            )

        unique_breaches = sorted(set(breach_names))
        exposed = bool(
            unique_breaches
            or intelx_res.get("records")
            or local_hits
            or comb_res.get("status") == "exposed"
            or lc_pub_res.get("status") == "exposed"
        )
        risk_score = min(
            100,
            len(unique_breaches) * 14
            + len(intelx_res.get("records", [])) * 20
            + len(local_hits) * 30,
        )
        return {
            "email": display_email,
            "domain": domain,
            "exposed": exposed,
            "breach_count": len(unique_breaches),
            "breaches": unique_breaches,
            "risk_score": risk_score,
            "providers": {
                "xposedornot": xon_res.get("status"),
                "proxynova_comb": comb_res.get("status"),
                "leakcheck_public": lc_pub_res.get("status"),
                "hibp_v3": hibp_res.get("status"),
                "intelx": intelx_res.get("status"),
                "crawled_leak_index": f"{len(local_hits)}_hits",
                "gravatar": "found" if gravatar_res.get("exists") else "none",
            },
            "findings": findings,
        }

    async def _query_dehashed_phone(self, e164: str) -> Dict[str, Any]:
        if not (self.dehashed_email and self.dehashed_key):
            return {
                "provider": "dehashed",
                "status": "not_configured",
                "databases": [],
                "note": "Set DEHASHED_EMAIL and DEHASHED_API_KEY in .env to enable phone breach correlation.",
            }
        cache_key = f"dehashed:phone:{e164}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("dehashed")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        "https://api.dehashed.com/search",
                        params={"query": f'phone:"{e164}"', "size": 50},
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
                    has_pw = any(e.get("password") or e.get("hashed_password") for e in entries)
                    # Strictly redacted counts & database names — never expose raw passwords
                    return {
                        "provider": "dehashed",
                        "status": "exposed" if entries else "clean",
                        "total": int(raw.get("total", len(entries)) or 0),
                        "databases": dbs[:25],
                        "password_material_exposed": has_pw,
                        "source_url": "https://dehashed.com/",
                    }

            return await cb.call(_req)

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
            out = dict(data)
            out["cache_hit"] = hit
            return out
        except Exception as exc:
            logger.warning(f"DeHashed phone lookup degraded: {exc}")
            return {"provider": "dehashed", "status": "unavailable", "databases": [], "error": str(exc)}

    async def _query_ipqs_phone(self, e164: str) -> Dict[str, Any]:
        """Optional authorized IPQualityScore Phone Validation API (live carrier, VoIP, active line & fraud score)."""
        if not self.ipqs_key:
            return {"provider": "ipqs_phone", "status": "not_configured"}
        cache_key = f"ipqs_phone:{e164}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("ipqs_phone")

            async def _req() -> Dict[str, Any]:
                url = f"https://www.ipqualityscore.com/api/json/phone/{quote(self.ipqs_key)}/{quote(e164)}"
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(url, headers={"User-Agent": "Oranfe/1.2"})
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "ipqs_phone", "status": "degraded"}
                    raw = resp.json() or {}
                    if not raw.get("success", True):
                        return {"provider": "ipqs_phone", "status": "degraded"}
                    return {
                        "provider": "ipqs_phone",
                        "status": "ok",
                        "carrier": str(raw.get("carrier") or ""),
                        "line_type": str(raw.get("line_type") or ""),
                        "active": raw.get("active"),
                        "voip": bool(raw.get("VOIP")),
                        "prepaid": bool(raw.get("prepaid")),
                        "risky": bool(raw.get("risky")),
                        "recent_abuse": bool(raw.get("recent_abuse")),
                        "fraud_score": int(raw.get("fraud_score", 0) or 0),
                        "caller_name": str(raw.get("name") or "") if str(raw.get("name") or "").upper() != "N/A" else "",
                        "city": str(raw.get("city") or ""),
                        "country": str(raw.get("country") or ""),
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            logger.warning(f"IPQS phone lookup degraded: {exc}")
            return {"provider": "ipqs_phone", "status": "unavailable"}

    async def _query_twilio_lookup(self, e164: str) -> Dict[str, Any]:
        """Optional authorized Twilio Lookup v2 API (live ported carrier/MNP line type & CNAM caller name)."""
        if not (self.twilio_sid and self.twilio_token):
            return {"provider": "twilio_lookup_v2", "status": "not_configured"}
        cache_key = f"twilio_v2:{e164}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("twilio_lookup_v2")

            async def _req() -> Dict[str, Any]:
                url = f"https://lookups.twilio.com/v2/PhoneNumbers/{quote(e164)}"
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(
                        url,
                        params={"Fields": "line_type_intelligence,caller_name"},
                        auth=(self.twilio_sid, self.twilio_token),
                        headers={"Accept": "application/json"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "twilio_lookup_v2", "status": "degraded"}
                    raw = resp.json() or {}
                    lti = raw.get("line_type_intelligence") or {}
                    cnam = raw.get("caller_name") or {}
                    return {
                        "provider": "twilio_lookup_v2",
                        "status": "ok",
                        "valid": bool(raw.get("valid", True)),
                        "carrier": str(lti.get("carrier_name") or ""),
                        "line_type": str(lti.get("type") or ""),
                        "caller_name": str(cnam.get("caller_name") or ""),
                        "caller_type": str(cnam.get("caller_type") or ""),
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
            return dict(data)
        except Exception as exc:
            logger.warning(f"Twilio Lookup v2 degraded: {exc}")
            return {"provider": "twilio_lookup_v2", "status": "unavailable"}

    async def check_phone_exposure(
        self,
        phone: str,
        *,
        default_region: str = "NG",
        redact: bool = True,
    ) -> Dict[str, Any]:
        """
        Phone intelligence + breach/reputation correlation:
        1. 100% offline E.164 carrier, region, line type, timezone & passive dork pivots.
        2. Local crawled paste/dark-web leak index search across E.164, bare digits, and national format.
        3. Optional KòbòGuard Reputation Ledger bridge ("Reported in KòbòGuard").
        4. Optional authorized live carrier/fraud/CNAM APIs (IPQualityScore, Twilio Lookup v2).
        5. Optional keyed Intelligence X & DeHashed phone breach enrichment (strictly redacted).
        """
        offline = analyze_phone_offline(phone, default_region=default_region)
        e164 = offline["e164"]
        display_phone = offline["masked"] if redact else e164
        findings: List[Dict[str, Any]] = list(offline.get("findings") or [])

        # Local crawled dark-web / paste leak index search across common phone representations
        local_hits: List[Dict[str, Any]] = []
        if self.storage:
            variants = []
            for v in (e164, offline.get("bare_digits") or "", offline.get("national_compact") or ""):
                if v and len(v) >= 7 and v not in variants:
                    variants.append(v)
            seen_keys = set()
            for v in variants:
                for hit in self.storage.search_crawled_leaks(v, limit=15):
                    key = (hit.get("url"), hit.get("indicator_type"), hit.get("discovered_at"))
                    if key not in seen_keys:
                        seen_keys.add(key)
                        local_hits.append(hit)

        intelx_res, dehashed_res, kobo_res, ipqs_res, twilio_res = await asyncio.gather(
            self._query_intelx(e164),
            self._query_dehashed_phone(e164),
            self.koboguard_rep.lookup(e164, kind="phone"),
            self._query_ipqs_phone(e164),
            self._query_twilio_lookup(e164),
        )

        # Merge authorized live carrier / CNAM details right into the primary phone finding when configured
        if findings and findings[0].get("collector") == "phone_osint_offline":
            ev0 = dict(findings[0].get("evidence") or {})
            if twilio_res.get("status") == "ok":
                if twilio_res.get("carrier"):
                    ev0["live_carrier"] = twilio_res["carrier"]
                if twilio_res.get("caller_name"):
                    ev0["caller_name"] = twilio_res["caller_name"]
                if twilio_res.get("line_type"):
                    ev0["live_line_type"] = twilio_res["line_type"]
            if ipqs_res.get("status") == "ok":
                if ipqs_res.get("carrier") and not ev0.get("live_carrier"):
                    ev0["live_carrier"] = ipqs_res["carrier"]
                if ipqs_res.get("caller_name") and not ev0.get("caller_name"):
                    ev0["caller_name"] = ipqs_res["caller_name"]
                ev0["fraud_score"] = f"{ipqs_res.get('fraud_score', 0)}/100"
            findings[0] = {**findings[0], "evidence": ev0}

        if ipqs_res.get("status") == "ok" and (ipqs_res.get("recent_abuse") or ipqs_res.get("fraud_score", 0) >= 75):
            findings.append(
                {
                    "collector": "ipqs_phone",
                    "category": "identity_intel",
                    "severity": "high" if ipqs_res.get("recent_abuse") else "medium",
                    "title": f"Phone Number Flagged for High Fraud Risk ({ipqs_res.get('fraud_score', 0)}/100) via IPQualityScore",
                    "entity_type": "phone",
                    "normalized_value": display_phone,
                    "confidence": "verified",
                    "evidence": {
                        "live_carrier": ipqs_res.get("carrier") or "",
                        "live_line_type": ipqs_res.get("line_type") or "",
                        "fraud_score": f"{ipqs_res.get('fraud_score', 0)}/100",
                    },
                }
            )

        if kobo_res.get("flagged"):
            findings.append(
                {
                    "collector": "koboguard_reputation",
                    "category": "reputation",
                    "severity": "high",
                    "title": "Reported in KòbòGuard Community Reputation Ledger",
                    "entity_type": "phone",
                    "normalized_value": display_phone,
                    "source_url": kobo_res.get("source_url"),
                    "confidence": "probable",
                    "evidence": {
                        "details": kobo_res.get("advisory") or "Reported in KòbòGuard across multiple recent independent submissions.",
                    },
                }
            )

        if local_hits:
            findings.append(
                {
                    "collector": "crawled_leak_index",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": f"Phone Matched {len(local_hits)} Locally Crawled Paste/Dark-Web Leak(s)",
                    "entity_type": "phone",
                    "normalized_value": display_phone,
                    "source_url": local_hits[0].get("url"),
                    "confidence": "verified",
                    "evidence": {
                        "matches": [
                            {
                                "url": h.get("url"),
                                "indicator_type": h.get("indicator_type"),
                                "discovered_at": h.get("discovered_at"),
                            }
                            for h in local_hits[:10]
                        ]
                    },
                }
            )

        if intelx_res.get("records"):
            findings.append(
                {
                    "collector": "intelx",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": f"Phone Found in Intelligence X Paste / Dark-Web Records ({len(intelx_res['records'])})",
                    "entity_type": "phone",
                    "normalized_value": display_phone,
                    "source_url": "https://intelx.io/",
                    "confidence": "verified",
                    "evidence": {"records": intelx_res["records"][:10]},
                }
            )

        if dehashed_res.get("status") == "exposed":
            dbs = dehashed_res.get("databases") or []
            findings.append(
                {
                    "collector": "dehashed",
                    "category": "breach",
                    "severity": "critical" if dehashed_res.get("password_material_exposed") else "high",
                    "title": f"Phone Matched {dehashed_res.get('total', 0)} Breach Record(s) across {len(dbs)} Database(s) (DeHashed)",
                    "entity_type": "phone",
                    "normalized_value": display_phone,
                    "source_url": "https://dehashed.com/",
                    "confidence": "verified",
                    "evidence": {
                        "breaches": dbs[:25],
                        "total_records": dehashed_res.get("total", 0),
                        "password_risk": "exposed" if dehashed_res.get("password_material_exposed") else "unknown",
                    },
                }
            )

        exposed = bool(
            local_hits
            or intelx_res.get("records")
            or dehashed_res.get("status") == "exposed"
            or kobo_res.get("flagged")
            or (ipqs_res.get("status") == "ok" and ipqs_res.get("recent_abuse"))
        )
        return {
            **{k: v for k, v in offline.items() if k != "findings"},
            "exposed": exposed,
            "providers": {
                "phone_osint_offline": "ok",
                "koboguard_reputation": kobo_res.get("status"),
                "ipqs_phone": ipqs_res.get("status"),
                "twilio_lookup_v2": twilio_res.get("status"),
                "crawled_leak_index": f"{len(local_hits)}_hits",
                "intelx": intelx_res.get("status"),
                "dehashed": dehashed_res.get("status"),
            },
            "findings": findings,
        }

    async def _query_xposedornot_domain(self, domain: str) -> Dict[str, Any]:
        """Free zero-key XposedOrNot domain breach check (returns breaches affecting this corporate domain)."""
        clean = (domain or "").strip().lower().rstrip(".")
        cache_key = f"xon_domain:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("xposedornot")

            async def _req() -> Dict[str, Any]:
                url = f"https://api.xposedornot.com/v1/breaches?domain={quote(clean)}"
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.get(url, headers={"User-Agent": "Oranfe/1.2"})
                    if resp.status_code == 404:
                        return {"provider": "xposedornot_domain", "status": "clean", "breaches": []}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "xposedornot_domain", "status": "degraded", "breaches": []}
                    raw = resp.json() or {}
                    items = raw.get("exposedBreaches") or raw.get("ExposedBreaches") or []
                    if not isinstance(items, list):
                        items = []
                    breaches = []
                    for item in items[:15]:
                        if not isinstance(item, dict):
                            continue
                        bname = str(item.get("breachID") or item.get("breach") or item.get("name") or "").strip()
                        if not bname:
                            continue
                        exp_data = item.get("exposedData") or item.get("xposed_data") or []
                        if isinstance(exp_data, str):
                            exp_data = [p.strip() for p in re.split(r"[;,]+", exp_data) if p.strip()]
                        breaches.append(
                            {
                                "breach_name": bname,
                                "domain": str(item.get("domain") or clean),
                                "breach_date": str(item.get("breachedDate") or item.get("xposed_date") or ""),
                                "exposed_records": item.get("exposedRecords") or item.get("xposed_records"),
                                "exposed_data": exp_data,
                                "password_risk": str(item.get("passwordRisk") or item.get("password_risk") or "unknown").lower(),
                                "details": str(item.get("exposureDescription") or item.get("details") or "")[:360],
                            }
                        )
                    return {
                        "provider": "xposedornot_domain",
                        "status": "exposed" if breaches else "clean",
                        "breaches": breaches,
                    }

            return await cb.call(_req)

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
            out = dict(data)
            out["cache_hit"] = hit
            return out
        except Exception as exc:
            logger.warning(f"XposedOrNot domain lookup degraded: {exc}")
            return {"provider": "xposedornot_domain", "status": "unavailable", "breaches": []}

    async def _query_proxynova_comb(
        self,
        query: str,
        *,
        domain: Optional[str] = None,
        exact_email: Optional[str] = None,
        redact: bool = True,
        limit: int = 50,
    ) -> Dict[str, Any]:
        """Free zero-key ProxyNova COMB (3.2B breach corpus) lookup. Strictly redacts passwords (never returns plaintext)."""
        clean_q = (query or "").strip().lower()
        target_dom = (domain or "").strip().lower().rstrip(".")
        target_em = (exact_email or "").strip().lower()
        if not clean_q or (target_dom and is_reserved_test_domain(target_dom)):
            return {
                "provider": "proxynova_comb",
                "status": "skipped",
                "total_records": 0,
                "emails": [],
                "password_records_count": 0,
            }
        cache_key = f"proxynova_comb:{clean_q}:{int(redact)}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("proxynova_comb")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=min(self.timeout, 8.0)) as client:
                    resp = await client.get(
                        "https://api.proxynova.com/comb",
                        params={"query": clean_q, "start": 0, "limit": limit},
                        headers={"User-Agent": "Oranfe/1.2"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {
                            "provider": "proxynova_comb",
                            "status": "degraded",
                            "total_records": 0,
                            "emails": [],
                            "password_records_count": 0,
                        }
                    raw = resp.json() or {}
                    lines = raw.get("lines") or []
                    matched_emails: List[str] = []
                    seen = set()
                    pw_count = 0
                    matched_lines = 0
                    for line in lines:
                        if not isinstance(line, str) or ":" not in line:
                            continue
                        left, right = line.split(":", 1)
                        addr = left.strip().lower()
                        pw_val = right.strip()
                        if not EMAIL_VALID_RE.match(addr):
                            continue
                        if target_em and addr != target_em:
                            continue
                        if target_dom and not addr.endswith(f"@{target_dom}"):
                            continue
                        matched_lines += 1
                        if pw_val:
                            pw_count += 1
                        shown = mask_sensitive(addr, "email") if redact else addr
                        if shown not in seen:
                            seen.add(shown)
                            matched_emails.append(shown)
                    reported_total = int(raw.get("count", 0) or 0)
                    total_hits = reported_total if (matched_lines > 0 and reported_total >= matched_lines) else matched_lines
                    return {
                        "provider": "proxynova_comb",
                        "status": "exposed" if matched_emails else "clean",
                        "total_records": total_hits,
                        "emails": matched_emails[:30],
                        "password_records_count": pw_count,
                        "source_url": "https://www.proxynova.com/tools/comb",
                    }

            return await cb.call(_req)

        try:
            data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
            out = dict(data)
            out["cache_hit"] = hit
            return out
        except Exception as exc:
            logger.warning(f"ProxyNova COMB lookup degraded: {exc}")
            return {
                "provider": "proxynova_comb",
                "status": "unavailable",
                "total_records": 0,
                "emails": [],
                "password_records_count": 0,
            }

    async def _discover_public_domain_emails(
        self, domain: str, *, seed_emails: Optional[List[str]] = None, limit: int = 8
    ) -> List[str]:
        """Passively harvest publicly published @<domain> addresses from target website, PGP keyserver, and DNS/RDAP seeds."""
        clean = (domain or "").strip().lower().rstrip(".")
        if not clean or is_reserved_test_domain(clean):
            return []

        email_re = re.compile(r"\b([a-zA-Z][a-zA-Z0-9._+-]{1,40}@" + re.escape(clean) + r")\b", re.I)
        ignore_prefixes = {"noreply", "no-reply", "donotreply", "do-not-reply", "mailer-daemon", "postmaster"}
        found: set[str] = set()

        def _ingest(text: str) -> None:
            for match in email_re.findall(text or ""):
                addr = match.strip().lower()
                local = addr.split("@", 1)[0]
                if local in ignore_prefixes or any(local.endswith(ext) for ext in (".png", ".jpg", ".svg", ".webp", ".css", ".js")):
                    continue
                if EMAIL_VALID_RE.match(addr):
                    found.add(addr)

        for seed in (seed_emails or []):
            _ingest(str(seed))

        async def _fetch_page(path: str) -> None:
            try:
                resp = await safe_httpx_get(
                    f"https://{clean}{path}",
                    headers={"User-Agent": "Oranfe/1.2"},
                    timeout=3.5,
                    max_redirects=2,
                )
                if resp.status_code == 200 and len(resp.text) <= 600_000:
                    _ingest(resp.text)
            except Exception:
                return

        async def _fetch_pgp() -> None:
            try:
                async with httpx.AsyncClient(timeout=3.5) as client:
                    resp = await client.get(
                        "https://keyserver.ubuntu.com/pks/lookup",
                        params={"op": "index", "options": "mr", "search": f"@{clean}"},
                        headers={"User-Agent": "Oranfe/1.2"},
                    )
                    if resp.status_code == 200:
                        _ingest(resp.text)
            except Exception:
                return

        paths = ["/", "/contact", "/contact-us", "/about-us", "/.well-known/security.txt"]
        await asyncio.gather(*[_fetch_page(p) for p in paths], _fetch_pgp(), return_exceptions=True)
        return sorted(found)[:limit]

    async def check_domain_staff_exposure(
        self,
        domain: str,
        *,
        redact: bool = True,
        seed_emails: Optional[List[str]] = None,
        hudson_rock_email_fn: Optional[Any] = None,
        reveal: bool = False,
    ) -> Dict[str, Any]:
        """
        Domain-level staff email & password exposure correlation (strictly redacted — never raw passwords).
        `reveal` shows full emails/names for breach-sourced accounts; set it only once the caller has proven
        ownership of the domain (DNS TXT). Only compromised people are ever listed, never the whole roster.
        1. XposedOrNot domain breach records (exposed data classes & password risk).
        2. ProxyNova COMB 3.2B breach corpus search for `@<domain>` leaked emails & credential counts.
        3. Passive public `@<domain>` email discovery (website + PGP + DNS/RDAP) verified against Hudson Rock & XposedOrNot.
        4. Local crawled dark-web / paste index search for `@<domain>` staff emails & combo leaks.
        5. Optional Intelligence X domain paste/dark-web lookup (`INTELX_API_KEY`).
        """
        clean = (domain or "").strip().lower().rstrip(".")
        xon_dom, intelx_res, comb_res, staff_dir, ident_res = await asyncio.gather(
            self._query_xposedornot_domain(clean),
            self._query_intelx(clean),
            self._query_proxynova_comb(f"@{clean}", domain=clean, redact=redact),
            self.people_osint.discover_staff(clean, seed_blobs=seed_emails),
            self.domain_identities.collect(clean),
        )
        discovered_emails: List[str] = list(staff_dir.get("emails") or [])[:12]
        discovered_people: List[Dict[str, Any]] = list(staff_dir.get("people") or [])[:25]
        candidate_email_map: Dict[str, Dict[str, Any]] = dict(staff_dir.get("candidate_email_map") or {})
        discovery_sources: List[str] = list(staff_dir.get("sources_queried") or [])
        configured_people_apis: List[str] = list(staff_dir.get("configured_people_apis") or [])
        person_by_email: Dict[str, Dict[str, Any]] = {
            str(p.get("email") or "").lower(): p for p in discovered_people if p.get("email")
        }

        # Search local crawled dark-web / paste leaks for `@<domain>` staff emails & credential combos
        local_staff_hits = (
            self.storage.search_crawled_leaks(f"@{clean}", limit=30)
            if self.storage
            else []
        )
        findings: List[Dict[str, Any]] = []

        if comb_res.get("status") == "exposed":
            comb_emails = comb_res.get("emails") or []
            pw_cnt = int(comb_res.get("password_records_count", 0) or 0)
            total_comb = int(comb_res.get("total_records", len(comb_emails)) or len(comb_emails))
            findings.append(
                {
                    "collector": "proxynova_comb",
                    "category": "breach",
                    "severity": "critical",
                    "title": (
                        f"COMB Breach Corpus Exposed {total_comb} Leaked '@{clean}' Email Record(s)"
                        + (f" ({pw_cnt} with password material, redacted)" if pw_cnt else "")
                    ),
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": comb_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": {
                        "breach_name": "COMB (Compilation of Many Breaches)",
                        "sample_staff_emails": comb_emails[:25],
                        "total_records": total_comb,
                        "password_records_count": pw_cnt,
                        "password_risk": "plaintext" if pw_cnt else "unknown",
                        "password_guidance": (
                            "Raw plaintext passwords are never displayed. Force IdP password resets for listed "
                            "accounts and let staff verify passwords privately via Tool 01 (Password check)."
                        ),
                    },
                }
            )

        # Named accounts from keyed breach sources (HIBP domain search, DeHashed, LeakCheck). Only people who
        # actually appear in breach data are listed. Masked until the caller has verified the domain.
        domain_identities = list(ident_res.get("identities") or [])
        if domain_identities:
            shown = present_identities(domain_identities, reveal=reveal)
            providers_used = sorted({p for i in domain_identities for p in i.get("providers", [])})
            provider_names = [PROVIDER_LABELS.get(p, p) for p in providers_used]
            any_pw = any(i.get("has_password") for i in domain_identities)
            findings.append(
                {
                    "collector": "domain_identity_sources",
                    "category": "breach",
                    "severity": "critical",
                    "title": (
                        f"{len(domain_identities)} Compromised '@{clean}' Account(s) Identified in Breach Data "
                        f"({', '.join(provider_names)})"
                    ),
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "confidence": "verified",
                    "evidence": {
                        "compromised_identities": shown[:50],
                        "identity_sources": provider_names,
                        "visibility": "full" if reveal else "masked",
                        "visibility_note": (
                            ""
                            if reveal
                            else f"Names and emails are masked because ownership of '{clean}' is not verified. "
                            "Verify it with a DNS TXT record (Tool 03) to see them in full."
                        ),
                        "password_risk": "plaintext_or_hash_present" if any_pw else "unknown",
                        "password_guidance": (
                            "Passwords are never displayed. Force IdP password resets and revoke active sessions "
                            "for every listed account, and let staff verify passwords privately via Tool 01."
                        ),
                    },
                }
            )

        # Verify discovered public @<domain> emails + pattern-derived emails from named employees
        # against Hudson Rock (search-by-email), LeakCheck Public (free), and XposedOrNot.
        # Pattern-derived candidates are ONLY surfaced if a breach/infostealer feed confirms a real hit.
        emails_to_verify: List[tuple[str, bool, Optional[Dict[str, Any]]]] = [
            (em, True, person_by_email.get(em)) for em in discovered_emails[:8]
        ]
        for cand_em, p_info in list(candidate_email_map.items())[:6]:
            if len(emails_to_verify) >= 12:
                break
            emails_to_verify.append((cand_em, False, p_info))

        verified_compromised: List[Dict[str, Any]] = []
        if emails_to_verify:
            async def _verify_one(idx: int, addr: str, is_public: bool, p_info: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
                hr_hit: Dict[str, Any] = {}
                lc_hit: Dict[str, Any] = {}
                xon_hit: Dict[str, Any] = {}
                if hudson_rock_email_fn is not None:
                    try:
                        hr_hit = await hudson_rock_email_fn(addr, "email")
                    except Exception:
                        hr_hit = {}
                if idx < 4:
                    try:
                        lc_hit = await self._query_leakcheck_public(addr)
                    except Exception:
                        lc_hit = {}
                if idx < 3:
                    try:
                        xon_hit = await self._query_xposedornot(addr)
                    except Exception:
                        xon_hit = {}
                breaches = sorted(set(list(xon_hit.get("breaches") or []) + list(lc_hit.get("sources") or [])))
                exposed_fields = list(lc_hit.get("fields") or [])
                if hr_hit.get("compromised") or breaches:
                    full_name = str((p_info or {}).get("name") or "").strip()
                    role = str((p_info or {}).get("role") or "").strip()
                    label = f"{full_name} ({role})" if (full_name and role) else full_name
                    return {
                        "name_label": label,
                        "email": mask_sensitive(addr, "email") if (redact and not reveal) else addr,
                        "breaches": breaches[:12],
                        "exposed_data": exposed_fields[:10],
                        "stealer_records": int(hr_hit.get("stealer_records", 0) or 0),
                        "affected_machines": list(hr_hit.get("affected_machines") or [])[:5],
                        "urls": list(hr_hit.get("urls") or [])[:8],
                    }
                return None

            checked_rows = await asyncio.gather(
                *[_verify_one(i, em, pub, pi) for i, (em, pub, pi) in enumerate(emails_to_verify)],
                return_exceptions=True,
            )
            verified_compromised = [r for r in checked_rows if isinstance(r, dict)]

        staff_directory_labels: List[str] = []
        for p in discovered_people[:20]:
            nm = str(p.get("name") or "").strip()
            rl = str(p.get("role") or "").strip()
            em = str(p.get("email") or "").strip()
            src = str(p.get("source") or "").strip()
            head = f"{nm} ({rl})" if (nm and rl) else (nm or em)
            if nm and em:
                head = f"{head} — {em}"
            if src:
                head = f"{head} [{src}]"
            if head:
                staff_directory_labels.append(head)

        if verified_compromised:
            comp_emails = [r["email"] for r in verified_compromised]
            comp_names = [r["name_label"] for r in verified_compromised if r.get("name_label")]
            comp_breaches = sorted({b for r in verified_compromised for b in r.get("breaches", [])})
            comp_fields = sorted({fld for r in verified_compromised for fld in r.get("exposed_data", [])})
            comp_urls: List[str] = []
            for r in verified_compromised:
                for u in r.get("urls", []):
                    if u not in comp_urls:
                        comp_urls.append(u)
            comp_machines = [m for r in verified_compromised for m in r.get("affected_machines", [])][:8]
            findings.append(
                {
                    "collector": "public_staff_email_audit",
                    "category": "breach",
                    "severity": "critical",
                    "title": (
                        f"{len(verified_compromised)} Discovered '@{clean}' Staff Account(s) Confirmed Compromised"
                        + (f" ({', '.join(comp_names[:3])})" if comp_names else "")
                    ),
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "confidence": "verified",
                    "evidence": {
                        "compromised_names": comp_names,
                        "sample_staff_emails": comp_emails,
                        "breaches": comp_breaches[:15],
                        "exposed_data": comp_fields[:12],
                        "urls": comp_urls[:12],
                        "affected_machines": comp_machines,
                        # Only the compromised people are listed. The rest of the discovered roster is
                        # deliberately not shown or stored.
                        "staff_checked_count": len(emails_to_verify),
                        "discovery_sources": discovery_sources,
                    },
                }
            )
        elif discovered_emails or staff_directory_labels:
            unlock_hint = (
                ""
                if configured_people_apis
                else " For full employee rosters (names, titles & LinkedIn emails), configure free-tier "
                "HUNTER_API_KEY (50/mo free), TOMBA_API_KEY (25/mo free), or BRAVE_SEARCH_API_KEY (2,000/mo free), "
                "or audit your own staff list in Tool 03."
            )
            staff_pivots = [
                {"label": "Hunter.io directory", "url": f"https://hunter.io/try/search/{quote(clean)}"},
                {"label": "RocketReach staff", "url": f"https://rocketreach.co/search?keyword={quote(clean)}"},
                {"label": "LinkedIn people", "url": f"https://www.google.com/search?q={quote('site:linkedin.com/in ' + clean.split('.')[0])}"},
            ]
            findings.append(
                {
                    "collector": "public_staff_email_audit",
                    "category": "identity_intel",
                    "severity": "info",
                    "title": (
                        f"Checked {len(discovered_emails)} Public '@{clean}' Email(s) Across "
                        f"{len(staff_directory_labels)} Discovered Staff Profile(s) — None Compromised in Free Feeds"
                    ),
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "confidence": "verified",
                    "evidence": {
                        # Counts only: nobody who is not compromised is named.
                        "staff_checked_count": len(emails_to_verify),
                        "discovery_sources": discovery_sources,
                        "pivot_links": staff_pivots,
                        "details": (
                            "Automatically verified discovered addresses against Hudson Rock, LeakCheck Public, "
                            f"and XposedOrNot.{unlock_hint}"
                        ),
                    },
                }
            )

        for b in xon_dom.get("breaches") or []:
            exp_data = b.get("exposed_data") or []
            pw_risk = str(b.get("password_risk") or "unknown").lower()
            has_pw = pw_risk in ("plaintext", "easytocrack") or any("password" in str(x).lower() for x in exp_data)
            date_part = f" ({b['breach_date']})" if b.get("breach_date") else ""
            data_part = f" — {', '.join(str(x) for x in exp_data[:4])}" if exp_data else ""
            ev: Dict[str, Any] = {
                "breach_name": b["breach_name"],
                "domain": clean,
                "breach_date": b.get("breach_date") or "",
                "exposed_data": exp_data,
                "password_risk": pw_risk,
                "total_records": b.get("exposed_records"),
                "details": b.get("details") or "",
            }
            if has_pw:
                ev["password_guidance"] = (
                    "Passwords or password hashes were exposed for this domain. Verify specific staff passwords "
                    "privately via Tool 01 (Password check) and audit staff addresses via Tool 03 (Staff email audit)."
                )
            findings.append(
                {
                    "collector": "xposedornot_domain",
                    "category": "breach",
                    "severity": "critical" if pw_risk in ("plaintext", "easytocrack") else "high",
                    "title": f"Domain Breach Record: {b['breach_name']}{date_part}{data_part}",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "confidence": "verified",
                    "evidence": ev,
                }
            )

        if local_staff_hits:
            sample_emails = sorted(
                {
                    mask_sensitive(str(h.get("indicator_value") or "").split(":")[0].strip().lower(), "email")
                    if redact
                    else str(h.get("indicator_value") or "").split(":")[0].strip().lower()
                    for h in local_staff_hits
                    if "@" in str(h.get("indicator_value") or "")
                }
            )[:15]
            combo_hits = sum(
                1 for h in local_staff_hits if str(h.get("indicator_type") or "") == "credential_combo"
            )
            findings.append(
                {
                    "collector": "crawled_leak_index",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": (
                        f"Staff Emails & Credentials for '@{clean}' Matched {len(local_staff_hits)} "
                        f"Crawled Leak(s)" + (f" ({combo_hits} email:password combo(s))" if combo_hits else "")
                    ),
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": local_staff_hits[0].get("url"),
                    "confidence": "verified",
                    "evidence": {
                        "sample_staff_emails": sample_emails,
                        "password_records_count": combo_hits,
                        "password_guidance": (
                            "Raw plaintext passwords are never displayed. Force IdP password resets and revoke "
                            "active sessions for affected staff accounts immediately."
                        ),
                        "matches": [
                            {
                                "url": h.get("url"),
                                "indicator_type": h.get("indicator_type"),
                                "discovered_at": h.get("discovered_at"),
                            }
                            for h in local_staff_hits[:10]
                        ],
                    },
                }
            )

        if intelx_res.get("records"):
            findings.append(
                {
                    "collector": "intelx",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": f"Intelligence X Domain Paste / Dark-Web Staff Records ({len(intelx_res['records'])})",
                    "entity_type": "domain",
                    "normalized_value": clean,
                    "source_url": "https://intelx.io/",
                    "confidence": "verified",
                    "evidence": {"records": intelx_res["records"][:10]},
                }
            )

        return {
            "domain": clean,
            "exposed": any(f.get("severity") != "info" for f in findings),
            "domain_breach_count": len(xon_dom.get("breaches") or []),
            "comb_staff_leak_hits": int(comb_res.get("total_records", 0) or 0),
            # Counts only. The roster itself is not returned, so it is not stored in scan history or exports.
            "staff_profiles_discovered": len(discovered_people),
            "public_emails_discovered_count": len(discovered_emails),
            "public_emails_compromised": len(verified_compromised),
            "domain_identities_found": len(domain_identities),
            "identity_sources": ident_res.get("sources") or {},
            "local_staff_leak_hits": len(local_staff_hits),
            "providers": {
                "xposedornot_domain": xon_dom.get("status"),
                "proxynova_comb": comb_res.get("status"),
                "people_osint": ",".join(discovery_sources) or "checked",
                "intelx": intelx_res.get("status"),
                "crawled_leak_index": f"{len(local_staff_hits)}_hits",
            },
            "findings": findings,
        }

    async def audit_staff_emails(
        self,
        emails: List[str],
        *,
        redact: bool = True,
        concurrency: int = 5,
    ) -> Dict[str, Any]:
        """Run bounded concurrent breach exposure audit across an organization's staff email list."""
        deduped: List[str] = []
        invalid: List[str] = []
        seen = set()
        for raw in emails[:250]:
            candidate = (raw or "").strip().lower()
            if not candidate:
                continue
            if not EMAIL_VALID_RE.match(candidate):
                invalid.append(raw)
                continue
            if candidate not in seen:
                seen.add(candidate)
                deduped.append(candidate)

        sem = asyncio.Semaphore(max(1, min(10, concurrency)))

        async def _check_one(addr: str) -> Dict[str, Any]:
            async with sem:
                return await self.check_email_exposure(addr, redact=redact)

        results = await asyncio.gather(*[_check_one(addr) for addr in deduped])
        exposed_staff = [r for r in results if r["exposed"]]
        all_findings: List[Dict[str, Any]] = []
        breach_freq: Dict[str, int] = {}
        for r in results:
            all_findings.extend(r["findings"])
            for b in r["breaches"]:
                breach_freq[b] = breach_freq.get(b, 0) + 1

        top_breaches = sorted(breach_freq.items(), key=lambda kv: kv[1], reverse=True)[:15]
        exposure_pct = round((len(exposed_staff) / len(deduped)) * 100.0, 1) if deduped else 0.0
        return {
            "total_checked": len(deduped),
            "invalid_entries": len(invalid),
            "exposed_count": len(exposed_staff),
            "exposure_percentage": exposure_pct,
            "top_breaches": [{"breach": k, "affected_staff": v} for k, v in top_breaches],
            "staff_results": [
                {
                    "email": r["email"],
                    "exposed": r["exposed"],
                    "breach_count": r["breach_count"],
                    "breaches": r["breaches"][:10],
                    "risk_score": r["risk_score"],
                }
                for r in sorted(results, key=lambda x: x["risk_score"], reverse=True)
            ],
            "findings": all_findings,
        }
