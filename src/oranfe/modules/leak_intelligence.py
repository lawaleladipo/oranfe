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
from ..core.storage import Storage
from ..utils.logger import setup_logger
from .breach_checker import BreachChecker
from .pii_secret_scanner import mask_sensitive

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
                    "source_url": "https://xposedornot.com/",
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

        xon_res, hibp_res, intelx_res, gravatar_res = await asyncio.gather(
            self._query_xposedornot(clean_email),
            self._query_hibp_v3(clean_email),
            self._query_intelx(clean_email),
            self._query_gravatar(clean_email),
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
                    "source_url": "https://xposedornot.com/",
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
                    "source_url": "https://xposedornot.com/",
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
                    "title": f"Email Appeared in {pcnt} Public Paste Dump(s) (XposedOrNot)",
                    "entity_type": "email",
                    "normalized_value": display_email,
                    "source_url": "https://xposedornot.com/",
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
        exposed = bool(unique_breaches or intelx_res.get("records") or local_hits)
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
                "hibp_v3": hibp_res.get("status"),
                "intelx": intelx_res.get("status"),
                "crawled_leak_index": f"{len(local_hits)}_hits",
                "gravatar": "found" if gravatar_res.get("exists") else "none",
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
