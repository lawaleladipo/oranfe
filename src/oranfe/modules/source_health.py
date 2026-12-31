"""Detect which outside data sources could not be reached during a scan.

A failed source adds no findings, so without this a blocked network looks exactly like a clean
result. The report uses this to say "incomplete" instead of implying "nothing found".
"""

from __future__ import annotations

from typing import Any, Dict, List, Set

# Statuses that mean "we tried and could not get an answer". Not failures: not_configured, skipped,
# unsupported (nothing was attempted) and clean/ok/matched/flagged (an answer was obtained).
UNAVAILABLE_STATUSES = {"degraded", "unavailable", "error", "timeout", "failed"}
NOT_ATTEMPTED_STATUSES = {"not_configured", "skipped", "unsupported", "skipped_ipv6"}

SOURCE_LABELS = {
    "hudson_rock": "Hudson Rock",
    "hudson_rock_urls": "Hudson Rock URLs",
    "ransomware_live": "ransomware.live",
    "alienvault_otx": "AlienVault OTX",
    "abusech_urlhaus": "abuse.ch URLhaus",
    "abusech_threatfox": "abuse.ch ThreatFox",
    "virustotal": "VirusTotal / Google Threat Intelligence",
    "hibp_domain": "Have I Been Pwned (domain)",
    "securitytrails": "SecurityTrails",
    "greynoise": "GreyNoise",
    "dnsbl": "DNS blocklists",
    "ripestat": "RIPEstat",
    "rdap": "Domain registry (RDAP)",
    "certificate_transparency": "Certificate transparency (crt.sh)",
    "wayback": "Wayback Machine",
    "urlscan": "urlscan.io",
    "http_security": "Website headers",
    "leakcheck": "LeakCheck",
    "dehashed": "DeHashed",
    "xposedornot": "XposedOrNot",
    "xposedornot_domain": "XposedOrNot (domain)",
    "proxynova_comb": "ProxyNova COMB",
    "leakcheck_public": "LeakCheck (public)",
}

_MAX_DEPTH = 5


def _label(key: str, node: Dict[str, Any]) -> str:
    raw = str(node.get("provider") or key)
    return SOURCE_LABELS.get(raw) or SOURCE_LABELS.get(key) or raw.replace("_", " ")


def collect_source_health(summary: Dict[str, Any]) -> Dict[str, Any]:
    """Return {"unavailable": [labels], "checked": N, "total": M} for a scan summary."""
    unavailable: Set[str] = set()
    checked = 0

    def walk(node: Any, key: str, depth: int) -> None:
        nonlocal checked
        if depth > _MAX_DEPTH:
            return
        if isinstance(node, dict):
            status = node.get("status")
            if isinstance(status, str):
                if status in UNAVAILABLE_STATUSES:
                    unavailable.add(_label(key, node))
                elif status not in NOT_ATTEMPTED_STATUSES:
                    checked += 1
            for child_key, child in node.items():
                if isinstance(child_key, str) and child_key.endswith("_error") and child:
                    unavailable.add(child_key[: -len("_error")].replace("_", " "))
                if isinstance(child, (dict, list)):
                    walk(child, str(child_key), depth + 1)
        elif isinstance(node, list):
            for item in node[:50]:
                if isinstance(item, (dict, list)):
                    walk(item, key, depth + 1)

    walk(summary, "", 0)

    # DNS lookups that failed (as opposed to "no such record") are reported by the DNS collector.
    dns = summary.get("dns_records") or {}
    posture = summary.get("email_security") or summary.get("email_domain_posture") or {}
    if (isinstance(dns, dict) and dns.get("LOOKUP_ERRORS")) or (
        isinstance(posture, dict) and posture.get("unverified")
    ):
        unavailable.add("DNS")
    elif isinstance(dns, dict) and dns:
        checked += 1

    names: List[str] = sorted(unavailable)
    return {"unavailable": names, "checked": checked, "total": checked + len(names)}


def incomplete_message(health: Dict[str, Any]) -> str:
    names = health.get("unavailable") or []
    shown = ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")
    return (
        f"Incomplete result: {len(names)} of {health.get('total', len(names))} data sources could not be "
        f"reached from this server ({shown}). 'No findings' here does not mean you are clear. "
        "Try again, or check the network, proxy or firewall settings of the machine running Oranfe."
    )
