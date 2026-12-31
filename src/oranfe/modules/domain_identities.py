"""Per-person compromised accounts for a domain, taken from keyed breach sources only.

Free feeds (Hudson Rock's free API, XposedOrNot) return counts. Naming the individual accounts needs a
keyed source that actually holds them:

  * Have I Been Pwned domain search (`HIBP_API_KEY`, domain verified in the HIBP dashboard)
  * DeHashed (`DEHASHED_API_KEY`, optionally `DEHASHED_EMAIL` for the legacy API)
  * LeakCheck (`LEAKCHECK_API_KEY`, plan with domain search)

Nothing here ever returns a password. Raw emails stay in memory; `present_identities` masks them unless the
caller has proven the domain is theirs (DNS TXT verification).
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache
from ..utils.logger import setup_logger
from .pii_secret_scanner import mask_sensitive

logger = setup_logger(__name__)

PROVIDER_LABELS = {
    "hibp_domain": "Have I Been Pwned",
    "dehashed": "DeHashed",
    "leakcheck": "LeakCheck",
}
_MAX_PER_PROVIDER = 100


def _as_list(value: Any) -> List[str]:
    """DeHashed v2 returns arrays, v1 returns scalars; accept both."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if str(v).strip()]
    text = str(value).strip()
    return [text] if text else []


def mask_name(name: str) -> str:
    """'Ada Lovelace' -> 'A** L******' (keeps length hints out: fixed three stars)."""
    parts = [p for p in str(name or "").split() if p]
    return " ".join(f"{p[0]}***" for p in parts)


def _row(email: str, *, provider: str, name: str = "", sources: Optional[List[str]] = None,
         websites: Optional[List[str]] = None, has_password: bool = False) -> Dict[str, Any]:
    return {
        "email": email.strip().lower(),
        "name": name.strip(),
        "sources": sorted({s for s in (sources or []) if s}),
        "websites": sorted({w for w in (websites or []) if w}),
        "providers": [provider],
        "has_password": bool(has_password),
    }


def merge_identities(rows: List[Dict[str, Any]], domain: str) -> List[Dict[str, Any]]:
    """Merge rows per email address; keep only addresses that belong to `domain`."""
    suffix = "@" + domain.lower()
    merged: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        email = str(r.get("email") or "").strip().lower()
        if not email.endswith(suffix) and not email.endswith("." + domain.lower()):
            continue
        cur = merged.get(email)
        if cur is None:
            merged[email] = {**r, "email": email}
            continue
        cur["name"] = cur.get("name") or r.get("name") or ""
        cur["sources"] = sorted(set(cur.get("sources", [])) | set(r.get("sources", [])))
        cur["websites"] = sorted(set(cur.get("websites", [])) | set(r.get("websites", [])))
        cur["providers"] = sorted(set(cur.get("providers", [])) | set(r.get("providers", [])))
        cur["has_password"] = bool(cur.get("has_password") or r.get("has_password"))
    return sorted(merged.values(), key=lambda x: x["email"])


def present_identities(identities: List[Dict[str, Any]], *, reveal: bool) -> List[Dict[str, Any]]:
    """Shape identities for a report. Masked unless `reveal` (domain ownership proven). No passwords, ever."""
    out: List[Dict[str, Any]] = []
    for i in identities:
        out.append(
            {
                "email": i["email"] if reveal else mask_sensitive(i["email"], "email"),
                "name": (i.get("name") or "") if reveal else mask_name(i.get("name") or ""),
                "compromised_on": list(i.get("sources") or []),
                "websites": list(i.get("websites") or []),
                "reported_by": [PROVIDER_LABELS.get(p, p) for p in i.get("providers", [])],
                "password_exposed": bool(i.get("has_password")),
            }
        )
    return out


class DomainIdentityCollector:
    """Ask each configured keyed source who at `domain` appears in its data."""

    def __init__(
        self,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
        client_factory: Optional[Callable[[], httpx.AsyncClient]] = None,
    ):
        self.cache = cache or SingleFlightCache(default_ttl=600)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.timeout = float(config.get("resilience.http_timeout_seconds", 12))
        self._client_factory = client_factory or (lambda: httpx.AsyncClient(timeout=self.timeout))

    # ---- providers: each returns (status dict, rows) ----

    async def _hibp_domain(self, client: httpx.AsyncClient, domain: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        key = str(config.get("hibp.api_key", "") or "")
        if not key:
            return {"provider": "hibp_domain", "status": "not_configured"}, []
        base = str(config.get("hibp.base_url") or "https://haveibeenpwned.com/api/v3").rstrip("/")
        resp = await client.get(
            f"{base}/breacheddomain/{quote(domain)}",
            headers={"hibp-api-key": key, "User-Agent": "Oranfe/1.2"},
        )
        if resp.status_code == 404:
            return {"provider": "hibp_domain", "status": "clean", "count": 0}, []
        if resp.status_code in (401, 403):
            reason = "invalid_api_key" if resp.status_code == 401 else "domain_not_verified_in_hibp_account"
            return {"provider": "hibp_domain", "status": "degraded", "http_status": resp.status_code, "reason": reason}, []
        if resp.status_code != 200:
            return {"provider": "hibp_domain", "status": "degraded", "http_status": resp.status_code}, []
        data = resp.json() or {}
        rows = [
            _row(f"{str(alias).strip()}@{domain}", provider="hibp_domain", sources=_as_list(breaches))
            for alias, breaches in list(data.items())[:_MAX_PER_PROVIDER]
            if str(alias).strip()
        ]
        return {"provider": "hibp_domain", "status": "exposed" if rows else "clean", "count": len(rows)}, rows

    async def _dehashed(self, client: httpx.AsyncClient, domain: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        key = str(config.get("feeds.dehashed_api_key", "") or "")
        email = str(config.get("feeds.dehashed_email", "") or "")
        if not key:
            return {"provider": "dehashed", "status": "not_configured"}, []
        entries: List[Any] = []
        resp = await client.post(
            "https://api.dehashed.com/v2/search",
            json={"query": f"domain:{domain}", "page": 1, "size": _MAX_PER_PROVIDER, "de_dupe": True},
            headers={"Dehashed-Api-Key": key, "Accept": "application/json"},
        )
        if resp.status_code in (401, 403, 404, 405) and email:
            # Legacy v1 subscription: basic auth with account email + key.
            resp = await client.get(
                "https://api.dehashed.com/search",
                params={"query": f"domain:{domain}", "size": _MAX_PER_PROVIDER},
                auth=(email, key),
                headers={"Accept": "application/json"},
            )
        if resp.status_code != 200:
            return {"provider": "dehashed", "status": "degraded", "http_status": resp.status_code}, []
        entries = (resp.json() or {}).get("entries") or []
        rows: List[Dict[str, Any]] = []
        for e in entries[:_MAX_PER_PROVIDER]:
            if not isinstance(e, dict):
                continue
            names = _as_list(e.get("name"))
            dbs = _as_list(e.get("database_name"))
            urls = _as_list(e.get("url"))
            has_pw = bool(_as_list(e.get("password")) or _as_list(e.get("hashed_password")))
            for addr in _as_list(e.get("email")):
                rows.append(_row(addr, provider="dehashed", name=names[0] if names else "",
                                 sources=dbs, websites=urls, has_password=has_pw))
        return {"provider": "dehashed", "status": "exposed" if rows else "clean", "count": len(rows)}, rows

    async def _leakcheck(self, client: httpx.AsyncClient, domain: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        key = str(config.get("feeds.leakcheck_api_key", "") or "")
        if not key:
            return {"provider": "leakcheck", "status": "not_configured"}, []
        resp = await client.get(
            f"https://leakcheck.io/api/v2/query/{quote(domain)}",
            params={"type": "domain"},
            headers={"X-API-Key": key, "Accept": "application/json"},
        )
        if resp.status_code != 200:
            return {"provider": "leakcheck", "status": "degraded", "http_status": resp.status_code}, []
        rows: List[Dict[str, Any]] = []
        for r in ((resp.json() or {}).get("result") or [])[:_MAX_PER_PROVIDER]:
            if not isinstance(r, dict) or not r.get("email"):
                continue
            src = r.get("source") if isinstance(r.get("source"), dict) else {}
            name = str(r.get("name") or f"{r.get('first_name') or ''} {r.get('last_name') or ''}").strip()
            rows.append(
                _row(str(r["email"]), provider="leakcheck", name=name, sources=[str(src.get("name") or "")],
                     has_password="password" in (r.get("fields") or []))
            )
        return {"provider": "leakcheck", "status": "exposed" if rows else "clean", "count": len(rows)}, rows

    # ---- orchestration ----

    async def collect(self, domain: str) -> Dict[str, Any]:
        clean = (domain or "").strip().lower().rstrip(".")
        if not clean:
            return {"identities": [], "sources": {}}
        cache_key = f"domain_identities:{clean}:{bool(config.get('hibp.api_key'))}:{bool(config.get('feeds.dehashed_api_key'))}:{bool(config.get('feeds.leakcheck_api_key'))}"

        async def _load() -> Dict[str, Any]:
            async with self._client_factory() as client:
                results = await asyncio.gather(
                    self._guarded("hibp_domain", self._hibp_domain, client, clean),
                    self._guarded("dehashed", self._dehashed, client, clean),
                    self._guarded("leakcheck", self._leakcheck, client, clean),
                )
            sources: Dict[str, Any] = {}
            rows: List[Dict[str, Any]] = []
            for status, provider_rows in results:
                sources[status["provider"]] = status
                rows.extend(provider_rows)
            return {"identities": merge_identities(rows, clean), "sources": sources}

        # Only cache when something was configured; unconfigured runs make no calls and cost nothing.
        if not any(config.get(k) for k in ("hibp.api_key", "feeds.dehashed_api_key", "feeds.leakcheck_api_key")):
            return await _load()
        data, _ = await self.cache.get_or_load(cache_key, _load, ttl=900)
        return dict(data)

    async def _guarded(self, name: str, fn: Callable[..., Any], client: httpx.AsyncClient, domain: str):
        try:
            return await fn(client, domain)
        except Exception as exc:  # network error, bad JSON, circuit open
            logger.warning(f"{name} domain lookup failed: {type(exc).__name__}: {exc}")
            return {"provider": name, "status": "unavailable", "error": type(exc).__name__}, []
