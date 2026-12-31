"""
KòbòGuard Ecosystem Bridge & Oranfe-Only Crypto Wallet Triage:
  1. Authoritative Nigerian Institutions Registry seeded from KòbòGuard (`OWNED_BRAND_APEX_ALLOWLIST`),
     powering Oranfe's Brand Lookalike Radar, Domain Watch, and Public Email-Security Report.
  2. Bidirectional KòbòGuard Reputation Ledger Bridge (`KOBOGUARD_API_URL` + `KOBOGUARD_BRIDGE_TOKEN`):
     surfaces corroborated community sightings inside Oranfe as "Reported in KòbòGuard".
  3. Domain Watch Alert Delivery via KòbòGuard's Telegram Bot (`TELEGRAM_BOT_TOKEN` + `ORANFE_TELEGRAM_CHAT_ID`).
  4. Oranfe-Only Crypto Wallet On-Chain & ThreatFox Triage (BTC, ETH/ERC-20, TRON / USDT TRC-20).
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache
from ..core.security import validate_public_url
from ..core.storage import Storage
from ..utils.logger import setup_logger
from .threat_feeds import ThreatFeedsEngine

logger = setup_logger(__name__)

# --- Authoritative Nigerian Institutions Seeded from KòbòGuard (`lib/ctiStore.ts`) ---
KOBOGUARD_NIGERIAN_INSTITUTIONS: List[Dict[str, str]] = [
    # Commercial & Digital Banks
    {"name": "GTBank / GTCO", "domain": "gtbank.com", "sector": "Bank"},
    {"name": "Access Bank", "domain": "accessbankplc.com", "sector": "Bank"},
    {"name": "Zenith Bank", "domain": "zenithbank.com", "sector": "Bank"},
    {"name": "FirstBank", "domain": "firstbanknigeria.com", "sector": "Bank"},
    {"name": "UBA", "domain": "ubagroup.com", "sector": "Bank"},
    {"name": "Fidelity Bank", "domain": "fidelitybank.ng", "sector": "Bank"},
    {"name": "FCMB", "domain": "fcmb.com", "sector": "Bank"},
    {"name": "Stanbic IBTC", "domain": "stanbicibtcbank.com", "sector": "Bank"},
    {"name": "Sterling Bank", "domain": "sterling.ng", "sector": "Bank"},
    {"name": "Wema Bank", "domain": "wemabank.com", "sector": "Bank"},
    {"name": "Ecobank", "domain": "ecobank.com", "sector": "Bank"},
    {"name": "Union Bank", "domain": "unionbankng.com", "sector": "Bank"},
    {"name": "Unity Bank", "domain": "unitybankng.com", "sector": "Bank"},
    {"name": "Providus Bank", "domain": "providusbank.com", "sector": "Bank"},
    {"name": "Globus Bank", "domain": "globusbank.com", "sector": "Bank"},
    {"name": "Jaiz Bank", "domain": "jaizbankplc.com", "sector": "Bank"},
    # Fintechs & Payment Infrastructure
    {"name": "Moniepoint", "domain": "moniepoint.com", "sector": "Fintech"},
    {"name": "OPay", "domain": "opayweb.com", "sector": "Fintech"},
    {"name": "PalmPay", "domain": "palmpay.com", "sector": "Fintech"},
    {"name": "Kuda Bank", "domain": "kuda.com", "sector": "Fintech"},
    {"name": "ALAT by Wema", "domain": "alat.ng", "sector": "Fintech"},
    {"name": "Paystack", "domain": "paystack.com", "sector": "Fintech"},
    {"name": "Flutterwave", "domain": "flutterwave.com", "sector": "Fintech"},
    {"name": "Interswitch", "domain": "interswitchgroup.com", "sector": "Fintech"},
    {"name": "PiggyVest", "domain": "piggyvest.com", "sector": "Fintech"},
    # Telcos & Regulators
    {"name": "MTN Nigeria", "domain": "mtn.ng", "sector": "Telco"},
    {"name": "Airtel Nigeria", "domain": "airtel.com.ng", "sector": "Telco"},
    {"name": "Globacom (Glo)", "domain": "gloworld.com", "sector": "Telco"},
    {"name": "9mobile", "domain": "9mobile.com.ng", "sector": "Telco"},
    {"name": "Central Bank of Nigeria (CBN)", "domain": "cbn.gov.ng", "sector": "Regulator"},
    {"name": "NIBSS", "domain": "nibss-plc.com.ng", "sector": "Regulator"},
    {"name": "NDIC", "domain": "ndic.gov.ng", "sector": "Regulator"},
    {"name": "EFCC", "domain": "efcc.gov.ng", "sector": "Regulator"},
    {"name": "NCC", "domain": "ncc.gov.ng", "sector": "Regulator"},
    {"name": "NITDA", "domain": "nitda.gov.ng", "sector": "Regulator"},
    {"name": "NDPC", "domain": "ndpc.gov.ng", "sector": "Regulator"},
]


def get_koboguard_app_url() -> str:
    val = config.get("platform.koboguard_url")
    if val is None:
        val = config.get("koboguard.app_url", "https://koboguard.vercel.app")
    return str(val or "").rstrip("/")


class KoboGuardReputationClient:
    """
    Read-only bridge client for KòbòGuard's reputation ledger (`KOBOGUARD_API_URL` + `KOBOGUARD_BRIDGE_TOKEN`).
    Surfaces corroborated sightings inside Oranfe findings as "Reported in KòbòGuard" without exposing
    raw counts or reporter identities.
    """

    def __init__(
        self,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
    ):
        self.cache = cache or SingleFlightCache(default_ttl=300)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.api_url = str(config.get("koboguard.api_url", "") or "").rstrip("/")
        self.bridge_token = str(config.get("koboguard.bridge_token", "") or "").strip()
        self.timeout = float(config.get("resilience.http_timeout_seconds", 8))

    @property
    def configured(self) -> bool:
        return bool(self.api_url and self.bridge_token)

    async def lookup(self, indicator: str, *, kind: str) -> Dict[str, Any]:
        """Query KòbòGuard reputation ledger for a phone, domain, or bank_account."""
        if not self.configured:
            return {"provider": "koboguard_reputation", "status": "not_configured", "flagged": False}
        clean = (indicator or "").strip()
        if not clean:
            return {"provider": "koboguard_reputation", "status": "skipped", "flagged": False}

        endpoint = f"{self.api_url}/api/reputation-lookup"
        validate_public_url(endpoint, allow_onion=False, resolve_dns=True)
        cache_key = f"koboguard_rep:{kind}:{clean.lower()}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("koboguard_reputation")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=min(self.timeout, 6.0), follow_redirects=False) as client:
                    resp = await client.post(
                        endpoint,
                        json={"kind": kind, "value": clean},
                        headers={
                            "Authorization": f"Bearer {self.bridge_token}",
                            "User-Agent": "Oranfe-KoboGuard-Bridge/1.0",
                            "Accept": "application/json",
                        },
                    )
                    if resp.status_code == 404:
                        return {"provider": "koboguard_reputation", "status": "clean", "flagged": False}
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"provider": "koboguard_reputation", "status": "degraded", "flagged": False}
                    raw = resp.json() or {}
                    flagged = bool(raw.get("flagged"))
                    advisory = str(
                        raw.get("safeAdvisoryText")
                        or raw.get("advisory")
                        or "Reported in KòbòGuard across multiple recent independent submissions."
                    )[:300]
                    return {
                        "provider": "koboguard_reputation",
                        "status": "flagged" if flagged else "clean",
                        "flagged": flagged,
                        "advisory": advisory if flagged else "",
                        "source_url": get_koboguard_app_url(),
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=300)
            return dict(data)
        except Exception as exc:
            logger.warning(f"KoboGuard reputation bridge degraded: {exc}")
            return {"provider": "koboguard_reputation", "status": "unavailable", "flagged": False}


class KoboGuardTelegramNotifier:
    """
    Delivers Oranfe Domain Watch lookalike & high-risk exposure alerts through KòbòGuard's Telegram bot
    (`TELEGRAM_BOT_TOKEN` + `ORANFE_TELEGRAM_CHAT_ID`).
    """

    def __init__(self, circuits: Optional[CircuitBreakerRegistry] = None):
        self.circuits = circuits or CircuitBreakerRegistry()
        self.bot_token = str(config.get("koboguard.telegram_bot_token", "") or "").strip()
        self.chat_id = str(config.get("koboguard.telegram_chat_id", "") or "").strip()

    @property
    def configured(self) -> bool:
        return bool(self.bot_token and self.chat_id)

    def format_domain_watch_message(self, job: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
        target = str(job.get("target", ""))[:100]
        score = int(job.get("risk_score", 0))
        sev = str(job.get("severity", "info")).upper()
        lookalikes = [f for f in findings if f.get("category") == "brand_impersonation"]
        top_items = (lookalikes or findings)[:5]
        lines = [
            f"Oranfe Domain Watch Alert — {sev} ({score}/100)",
            f"Target: {target}",
            f"Findings: {len(findings)} ({len(lookalikes)} lookalike/brand hit(s))",
            "",
        ]
        for item in top_items:
            lines.append(f"- [{str(item.get('severity', 'info')).upper()}] {item.get('title')}")
        lines.append("")
        lines.append(f"Triage scam links & messages: {get_koboguard_app_url()}")
        return "\n".join(lines)[:3800]

    async def notify_domain_watch(
        self,
        job: Dict[str, Any],
        findings: List[Dict[str, Any]],
        *,
        force: bool = False,
    ) -> Dict[str, Any]:
        if not self.configured:
            return {"dispatched": False, "reason": "telegram_not_configured"}
        is_domain_watch = job.get("scan_type") in ("brand", "organization") or bool(
            any(f.get("category") == "brand_impersonation" for f in findings)
        )
        score = int(job.get("risk_score", 0))
        min_score = int(config.get("webhooks.min_risk_score", 70))
        if not force and (not is_domain_watch or score < min_score):
            return {"dispatched": False, "reason": "below_threshold_or_non_domain_watch"}

        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        payload = {
            "chat_id": self.chat_id,
            "text": self.format_domain_watch_message(job, findings),
            "disable_web_page_preview": True,
        }
        cb = self.circuits.get("koboguard_telegram")

        async def _send() -> int:
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
                resp = await client.post(url, json=payload)
                if resp.status_code >= 500 or resp.status_code == 429:
                    resp.raise_for_status()
                return resp.status_code

        try:
            code = await cb.call(_send)
            return {"dispatched": 200 <= code < 300, "channel": "koboguard_telegram", "http_status": code}
        except Exception as exc:
            logger.warning(f"KoboGuard Telegram Domain Watch delivery degraded: {exc}")
            return {"dispatched": False, "channel": "koboguard_telegram", "error": str(exc)}


# --- Oranfe-Only Crypto Wallet Scam & Blockchain Triage (BTC, ETH/ERC-20, TRON / USDT TRC-20) ---

BTC_ADDR_RE = re.compile(r"^(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")
ETH_ADDR_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
TRON_ADDR_RE = re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$")


def classify_crypto_address(address: str) -> Tuple[str, str]:
    """Validate and classify a BTC, ETH/EVM, or TRON (USDT TRC-20) public wallet address."""
    raw = (address or "").strip()
    if ETH_ADDR_RE.match(raw):
        return "eth", raw
    if TRON_ADDR_RE.match(raw):
        return "tron", raw
    if BTC_ADDR_RE.match(raw):
        return "btc", raw
    raise ValueError(
        f"Unsupported or invalid wallet address {address!r}. Supply a valid BTC (1.../3.../bc1...), "
        "ETH/EVM (0x...), or TRON/USDT TRC-20 (T...) public address."
    )


class CryptoWalletInspector:
    """
    Zero-key Crypto Wallet Scam & Blockchain Triage for BTC, ETH/ERC-20, and TRON (USDT TRC-20):
    Correlates abuse.ch ThreatFox IOCs, local crawled dark-web leaks, Blockstream BTC activity,
    Tronscan TRC-20 scam/redTag labels, and passive Chainabuse/explorer pivots.
    """

    def __init__(
        self,
        *,
        storage: Optional[Storage] = None,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
        threat_feeds: Optional[ThreatFeedsEngine] = None,
    ):
        self.storage = storage
        self.cache = cache or SingleFlightCache(default_ttl=600)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.threat_feeds = threat_feeds or ThreatFeedsEngine(cache=self.cache, circuits=self.circuits)
        self.timeout = float(config.get("resilience.http_timeout_seconds", 10))

    async def _query_blockstream_btc(self, addr: str) -> Dict[str, Any]:
        cache_key = f"btc_blockstream:{addr}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("blockstream_btc")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=min(self.timeout, 8.0)) as client:
                    resp = await client.get(
                        f"https://blockstream.info/api/address/{quote(addr)}",
                        headers={"User-Agent": "Oranfe/1.2"},
                    )
                    if resp.status_code != 200:
                        return {"status": "unavailable"}
                    raw = resp.json() or {}
                    cs = raw.get("chain_stats") or {}
                    funded = int(cs.get("funded_txo_sum", 0) or 0)
                    spent = int(cs.get("spent_txo_sum", 0) or 0)
                    return {
                        "status": "ok",
                        "tx_count": int(cs.get("tx_count", 0) or 0),
                        "total_received_btc": round(funded / 1e8, 8),
                        "current_balance_btc": round((funded - spent) / 1e8, 8),
                        "source_url": f"https://blockstream.info/address/{addr}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=600)
            return dict(data)
        except Exception as exc:
            return {"status": "unavailable", "error": str(exc)}

    async def _query_tronscan(self, addr: str) -> Dict[str, Any]:
        cache_key = f"tronscan:{addr}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("tronscan_public")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=min(self.timeout, 8.0)) as client:
                    resp = await client.get(
                        "https://apilist.tronscanapi.com/api/accountv2",
                        params={"address": addr},
                        headers={"User-Agent": "Oranfe/1.2"},
                    )
                    if resp.status_code != 200:
                        return {"status": "unavailable"}
                    raw = resp.json() or {}
                    red_tag = str(raw.get("redTag") or "").strip()
                    blue_tag = str(raw.get("blueTag") or "").strip()
                    pub_tag = str(raw.get("publicTag") or "").strip()
                    tx_count = int(raw.get("totalTransactionCount", 0) or 0)
                    trc20_list = raw.get("withPriceTokens") or []
                    return {
                        "status": "ok",
                        "tx_count": tx_count,
                        "red_tag": red_tag,
                        "blue_tag": blue_tag,
                        "public_tag": pub_tag,
                        "trc20_tokens_count": len(trc20_list),
                        "source_url": f"https://tronscan.org/#/address/{addr}",
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=600)
            return dict(data)
        except Exception as exc:
            return {"status": "unavailable", "error": str(exc)}

    async def inspect_wallet(self, address: str, *, fetch_live: bool = True) -> Dict[str, Any]:
        """Inspect a BTC, ETH/ERC-20, or TRON/USDT TRC-20 wallet for scam IOCs, blockchain stats, and OSINT pivots."""
        network, clean_addr = classify_crypto_address(address)
        net_label = {
            "btc": "Bitcoin (BTC)",
            "eth": "Ethereum / EVM (ETH / ERC-20 / BSC)",
            "tron": "TRON (TRX / USDT TRC-20)",
        }[network]

        explorer_url = {
            "btc": f"https://blockstream.info/address/{clean_addr}",
            "eth": f"https://etherscan.io/address/{clean_addr}",
            "tron": f"https://tronscan.org/#/address/{clean_addr}",
        }[network]
        google_q = quote(f'"{clean_addr}" scam OR fraud OR hack')
        pivot_links = [
            {"label": "Chainabuse scam reports", "url": f"https://www.chainabuse.com/address/{quote(clean_addr)}"},
            {"label": f"{net_label.split()[0]} explorer", "url": explorer_url},
            {"label": "Google scam mentions", "url": f"https://www.google.com/search?q={google_q}"},
        ]

        local_hits = self.storage.search_crawled_leaks(clean_addr, limit=10) if self.storage else []
        tf_res: Dict[str, Any] = {"status": "skipped", "iocs": []}
        chain_res: Dict[str, Any] = {"status": "skipped"}

        if fetch_live:
            chain_coro = (
                self._query_blockstream_btc(clean_addr)
                if network == "btc"
                else self._query_tronscan(clean_addr)
                if network == "tron"
                else asyncio.sleep(0, result={"status": "explorer_pivot_only", "source_url": explorer_url})
            )
            tf_res, chain_res = await asyncio.gather(
                self.threat_feeds.query_abusech_threatfox(clean_addr),
                chain_coro,
            )

        findings: List[Dict[str, Any]] = []

        if tf_res.get("status") == "malicious":
            findings.append(
                {
                    "collector": "abusech_threatfox",
                    "category": "crypto_scam",
                    "severity": "critical",
                    "title": f"{net_label} Wallet Flagged on abuse.ch ThreatFox ({tf_res.get('matches', 1)} IOC match(es))",
                    "entity_type": "crypto_wallet",
                    "normalized_value": clean_addr,
                    "source_url": tf_res.get("source_url"),
                    "confidence": "verified",
                    "evidence": {"network": net_label, "iocs": tf_res.get("iocs") or [], "pivot_links": pivot_links},
                }
            )

        red_tag = str(chain_res.get("red_tag") or "").strip()
        pub_tag = str(chain_res.get("public_tag") or "").strip()
        if red_tag or any(w in pub_tag.lower() for w in ("scam", "phish", "fraud", "hack", "fake")):
            findings.append(
                {
                    "collector": "tronscan_public",
                    "category": "crypto_scam",
                    "severity": "critical",
                    "title": f"TRON / USDT TRC-20 Wallet Carries Scam / Risk Warning Tag ({red_tag or pub_tag})",
                    "entity_type": "crypto_wallet",
                    "normalized_value": clean_addr,
                    "source_url": explorer_url,
                    "confidence": "verified",
                    "evidence": {
                        "network": net_label,
                        "red_tag": red_tag,
                        "public_tag": pub_tag,
                        "tx_count": chain_res.get("tx_count"),
                        "pivot_links": pivot_links,
                    },
                }
            )

        if local_hits:
            findings.append(
                {
                    "collector": "crawled_leak_index",
                    "category": "darkweb_leak",
                    "severity": "critical",
                    "title": f"Crypto Wallet Matched {len(local_hits)} Locally Crawled Dark-Web / Extortion Page(s)",
                    "entity_type": "crypto_wallet",
                    "normalized_value": clean_addr,
                    "source_url": local_hits[0].get("url"),
                    "confidence": "verified",
                    "evidence": {"network": net_label, "matches": local_hits[:8], "pivot_links": pivot_links},
                }
            )

        tx_str = f" · {chain_res['tx_count']:,} tx" if isinstance(chain_res.get("tx_count"), int) else ""
        info_ev: Dict[str, Any] = {
            "network": net_label,
            "pivot_links": pivot_links,
        }
        if isinstance(chain_res.get("tx_count"), int):
            info_ev["tx_count"] = chain_res["tx_count"]
        if "total_received_btc" in chain_res:
            info_ev["total_received_btc"] = f"{chain_res['total_received_btc']} BTC"
            info_ev["current_balance_btc"] = f"{chain_res['current_balance_btc']} BTC"
        if chain_res.get("blue_tag") or pub_tag:
            info_ev["wallet_label"] = chain_res.get("blue_tag") or pub_tag
        if not findings:
            findings.append(
                {
                    "collector": "crypto_wallet_osint",
                    "category": "crypto_scam",
                    "severity": "info",
                    "title": f"{net_label} Wallet Triage{tx_str} (No ThreatFox / Scam Tag Hits Observed)",
                    "entity_type": "crypto_wallet",
                    "normalized_value": clean_addr,
                    "source_url": explorer_url,
                    "confidence": "verified",
                    "evidence": info_ev,
                }
            )

        return {
            "address": clean_addr,
            "network": network,
            "network_label": net_label,
            "explorer_url": explorer_url,
            "blockchain": chain_res,
            "threatfox": tf_res,
            "local_leak_hits": len(local_hits),
            "pivot_links": pivot_links,
            "findings": findings,
        }
