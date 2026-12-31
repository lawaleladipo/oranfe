"""Canonical server-side Cloudflare Turnstile Siteverify guard (fail-closed, action + hostname verified)."""

from __future__ import annotations

import re
from typing import Any, Dict, Set, Tuple
from urllib.parse import urlparse

import httpx

from ..config.settings import config
from ..utils.logger import setup_logger

logger = setup_logger(__name__)

SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
LOCAL_DEV_HOSTS = {"localhost", "127.0.0.1", "::1"}
# Strict Cloudflare Turnstile public sitekey format (prevents accidental multi-line secret leakage!)
SITEKEY_RE = re.compile(r"^[0-9A-Za-z_-]{16,80}$")


def _normalize_hostname(raw: str) -> str:
    val = (raw or "").strip().lower()
    if not val:
        return ""
    if "://" in val:
        val = (urlparse(val).hostname or "").lower()
    return val.split("/")[0].split(":")[0].strip(".")


def is_turnstile_misconfigured() -> bool:
    """True when TURNSTILE_SECRET is set cleanly, yet TURNSTILE_SITE_KEY is missing or malformed."""
    secret = (config.get("turnstile.secret") or "").strip()
    has_clean_secret = bool(secret and "\n" not in secret and "\u2028" not in secret)
    return has_clean_secret and not bool(get_public_sitekey())


def is_turnstile_enabled() -> bool:
    """Turnstile enforcement activates strictly when both TURNSTILE_SECRET and a valid TURNSTILE_SITE_KEY exist."""
    secret = (config.get("turnstile.secret") or "").strip()
    has_clean_secret = bool(secret and "\n" not in secret and "\u2028" not in secret)
    if not has_clean_secret:
        return False
    if not get_public_sitekey():
        logger.error(
            "TURNSTILE_SECRET is set but TURNSTILE_SITE_KEY is missing or malformed; "
            "Turnstile enforcement is paused until TURNSTILE_SITE_KEY is fixed."
        )
        return False
    return True


def get_public_sitekey() -> str:
    """Return validated single-token Turnstile sitekey; never leaks multi-line or malformed env values."""
    raw = (config.get("turnstile.site_key") or "").strip()
    if not raw or not SITEKEY_RE.fullmatch(raw):
        if raw:
            logger.error(
                "Malformed TURNSTILE_SITE_KEY detected (contains whitespace/newlines/extra lines); "
                "refusing to expose it via /api/v1/config/public."
            )
        return ""
    return raw


def get_expected_hostnames() -> Set[str]:
    """
    Resolve allowed Turnstile frontend hostnames (normalized, stripping scheme/slashes).
    Never permits localhost / 127.0.0.1 in production environments.
    """
    env = str(config.get("platform.env", "development")).lower()
    raw_hosts = config.get("turnstile.hostnames") or []
    if isinstance(raw_hosts, str):
        items = raw_hosts.split(",")
    else:
        items = list(raw_hosts)
    hosts = {_normalize_hostname(str(h)) for h in items}
    hosts.discard("")

    if env == "production":
        hosts = {h for h in hosts if h not in LOCAL_DEV_HOSTS}
    return hosts


async def verify_turnstile_token(
    *,
    token: str,
    expected_action: str,
    remote_ip: str = "",
) -> Tuple[bool, Dict[str, Any]]:
    """
    Canonical Cloudflare Turnstile Siteverify check.
    Requires:
      - non-empty token <= 2048 chars
      - non-empty expected_hostnames allowlist
      - HTTP 200 JSON from challenges.cloudflare.com/turnstile/v0/siteverify
      - result['success'] is True
      - result['action'] == expected_action
      - result['hostname'] in expected_hostnames
    Fails closed on any network, timeout, HTTP, or parsing error.
    """
    secret = (config.get("turnstile.secret") or "").strip()
    if not secret:
        return True, {"skipped": True, "reason": "turnstile_not_configured"}

    expected_hostnames = get_expected_hostnames()
    if (
        not isinstance(token, str)
        or not token.strip()
        or len(token) > 2048
        or not expected_hostnames
    ):
        return False, {
            "error": "missing_or_invalid_token_or_hostnames",
            "hostnames_configured": bool(expected_hostnames),
        }

    form_data = {
        "secret": secret,
        "response": token.strip(),
    }
    if remote_ip:
        form_data["remoteip"] = remote_ip

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                SITEVERIFY_URL,
                data=form_data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if resp.status_code != 200:
                logger.warning(f"Turnstile siteverify HTTP {resp.status_code}")
                return False, {"error": f"siteverify_http_{resp.status_code}"}
            result = resp.json()
    except Exception as exc:
        logger.warning(f"Turnstile siteverify failed closed: {exc}")
        return False, {"error": "siteverify_network_error"}

    success = result.get("success") is True
    action_ok = result.get("action") == expected_action
    hostname = _normalize_hostname(str(result.get("hostname") or ""))
    host_ok = hostname in expected_hostnames

    if not (success and action_ok and host_ok):
        return False, {
            "error": "turnstile_verification_failed",
            "success": success,
            "action_matched": action_ok,
            "hostname_matched": host_ok,
            "error_codes": result.get("error-codes") or [],
        }

    return True, {
        "verified": True,
        "action": result.get("action"),
        "hostname": hostname,
        "challenge_ts": result.get("challenge_ts"),
    }
