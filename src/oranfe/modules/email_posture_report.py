"""
Public Nigerian Banks & Fintechs Email-Security Posture Report (Neutral, Factual DNS-Only Observation).

Queries public DNS TXT / CAA / _dmarc / _mta-sts records for Nigerian banks and fintechs seeded
from KòbòGuard's authoritative institution registry. Distinguishes authoritative absence from
transient DNS lookup failures so no institution is unfairly graded on a timeout.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional

from ..core.resilience import SingleFlightCache
from .domain_osint import DomainOSINTCollector
from .koboguard_bridge import KOBOGUARD_NIGERIAN_INSTITUTIONS


def _summarize_spf(records: Dict[str, Any]) -> str:
    errors = set(records.get("LOOKUP_ERRORS") or [])
    if "TXT" in errors:
        return "unverified"
    spf_recs = [t for t in (records.get("TXT") or []) if t.lower().startswith("v=spf1")]
    if not spf_recs:
        return "missing"
    spf = spf_recs[0].lower()
    if "-all" in spf:
        return "strict (-all)"
    if "~all" in spf:
        return "softfail (~all)"
    if "?all" in spf:
        return "neutral (?all)"
    if "+all" in spf:
        return "permissive (+all)"
    return "present"


def _summarize_dmarc(records: Dict[str, Any]) -> str:
    errors = set(records.get("LOOKUP_ERRORS") or [])
    if "DMARC" in errors:
        return "unverified"
    dmarc_recs = [t for t in (records.get("DMARC") or []) if t.lower().startswith("v=dmarc1")]
    if not dmarc_recs:
        return "missing"
    m = re.search(r"(?:^|[;\s])p=(reject|quarantine|none)\b", dmarc_recs[0].lower())
    if m:
        return f"p={m.group(1)}"
    return "present"


class NigerianEmailPostureReport:
    """Generates a cached, neutral, factual SPF & DMARC posture table for Nigerian banks and fintechs."""

    def __init__(
        self,
        *,
        domain_osint: Optional[DomainOSINTCollector] = None,
        cache: Optional[SingleFlightCache] = None,
    ):
        self.domain_osint = domain_osint or DomainOSINTCollector()
        self.cache = cache or SingleFlightCache(default_ttl=21600)

    def list_institutions(self, sector: Optional[str] = None) -> List[Dict[str, str]]:
        if not sector:
            return [i for i in KOBOGUARD_NIGERIAN_INSTITUTIONS if i["sector"] in ("Bank", "Fintech")]
        sec_low = sector.strip().lower()
        if sec_low == "all":
            return list(KOBOGUARD_NIGERIAN_INSTITUTIONS)
        return [i for i in KOBOGUARD_NIGERIAN_INSTITUTIONS if i["sector"].lower() == sec_low]

    async def generate_report(
        self,
        *,
        sector: Optional[str] = None,
        live_dns: bool = True,
        concurrency: int = 8,
    ) -> Dict[str, Any]:
        """Return cached factual SPF/DMARC/CAA/MTA-STS grades across Nigerian banks & fintechs."""
        targets = self.list_institutions(sector=sector)
        cache_key = f"ng_email_posture:{(sector or 'bank_fintech').lower()}:{'live' if live_dns else 'static'}"

        async def _load() -> Dict[str, Any]:
            if not live_dns:
                rows = [
                    {
                        "name": inst["name"],
                        "domain": inst["domain"],
                        "sector": inst["sector"],
                        "spf": "not_queried",
                        "dmarc": "not_queried",
                        "caa": "not_queried",
                        "mta_sts": "not_queried",
                        "grade": "—",
                        "score": None,
                        "unverified_lookups": [],
                    }
                    for inst in targets
                ]
                return self._assemble(rows, live_dns=False)

            sem = asyncio.Semaphore(max(1, min(12, concurrency)))

            async def _check_one(inst: Dict[str, str]) -> Dict[str, Any]:
                async with sem:
                    try:
                        res = await self.domain_osint.dns_and_email_posture(inst["domain"])
                        recs = res.get("records") or {}
                        sec = res.get("email_security") or {}
                        errors = set(recs.get("LOOKUP_ERRORS") or [])
                        spf_status = _summarize_spf(recs)
                        dmarc_status = _summarize_dmarc(recs)
                        caa_status = (
                            "unverified"
                            if "CAA" in errors
                            else "present"
                            if recs.get("CAA")
                            else "absent"
                        )
                        mta_status = (
                            "unverified"
                            if "MTA_STS" in errors
                            else "present"
                            if recs.get("MTA_STS")
                            else "absent"
                        )
                        # If both SPF and DMARC timed out, display Unverified rather than an unearned grade
                        both_unverified = spf_status == "unverified" and dmarc_status == "unverified"
                        grade = "Unverified" if both_unverified else str(sec.get("grade") or "—")
                        score = None if both_unverified else sec.get("score")
                        return {
                            "name": inst["name"],
                            "domain": inst["domain"],
                            "sector": inst["sector"],
                            "spf": spf_status,
                            "dmarc": dmarc_status,
                            "caa": caa_status,
                            "mta_sts": mta_status,
                            "grade": grade,
                            "score": score,
                            "unverified_lookups": sorted(errors),
                        }
                    except Exception:
                        return {
                            "name": inst["name"],
                            "domain": inst["domain"],
                            "sector": inst["sector"],
                            "spf": "unverified",
                            "dmarc": "unverified",
                            "caa": "unverified",
                            "mta_sts": "unverified",
                            "grade": "Unverified",
                            "score": None,
                            "unverified_lookups": ["DNS"],
                        }

            rows = await asyncio.gather(*[_check_one(inst) for inst in targets])
            return self._assemble(list(rows), live_dns=True)

        data, hit = await self.cache.get_or_load(cache_key, _load, ttl=21600)
        out = dict(data)
        out["cache_hit"] = hit
        return out

    def _assemble(self, rows: List[Dict[str, Any]], *, live_dns: bool) -> Dict[str, Any]:
        grade_counts: Dict[str, int] = {}
        dmarc_reject = 0
        dmarc_quarantine = 0
        dmarc_none = 0
        dmarc_missing = 0
        for r in rows:
            g = str(r.get("grade") or "—")
            grade_counts[g] = grade_counts.get(g, 0) + 1
            dm = str(r.get("dmarc") or "")
            if dm == "p=reject":
                dmarc_reject += 1
            elif dm == "p=quarantine":
                dmarc_quarantine += 1
            elif dm == "p=none":
                dmarc_none += 1
            elif dm == "missing":
                dmarc_missing += 1
        return {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "live_dns": live_dns,
            "institution_count": len(rows),
            "methodology": (
                "Passive public DNS observation of primary apex domains seeded from KòbòGuard's "
                "institution list (TXT SPF, _dmarc TXT, CAA, and _mta-sts TXT). Measures published "
                "email-authentication policy only — does not probe servers, test internal security, "
                "or penalise transient DNS timeouts (marked Unverified)."
            ),
            "summary": {
                "dmarc_reject": dmarc_reject,
                "dmarc_quarantine": dmarc_quarantine,
                "dmarc_none": dmarc_none,
                "dmarc_missing": dmarc_missing,
                "grades": grade_counts,
            },
            "institutions": rows,
        }
