import os
import secrets
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse

import yaml
from dotenv import load_dotenv


def safe_https_origin(raw: str) -> str:
    """Return scheme://host[:port] for a plain https URL, else '' (blocks javascript:, http:, creds, junk)."""
    value = (raw or "").strip()
    try:
        parsed = urlparse(value)
    except ValueError:
        return ""
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return ""
    if any(ch in value for ch in ' \t\r\n"\'<>\\'):
        return ""
    host = parsed.hostname.lower()
    port = f":{parsed.port}" if parsed.port else ""
    return f"https://{host}{port}"


class Config:
    def __init__(self):
        self.base_dir = Path(__file__).resolve().parent.parent.parent.parent
        self._runtime_secret = secrets.token_hex(32)
        self._load_environment()
        self._load_config()

    def _load_environment(self):
        env_path = self.base_dir / ".env"
        if env_path.exists():
            load_dotenv(env_path)
        # Pre-rename OMNI_* variables keep working: copy each to ORANFE_* unless that is already set.
        for name, value in list(os.environ.items()):
            if name.startswith("OMNI_") and f"ORANFE_{name[5:]}" not in os.environ:
                os.environ[f"ORANFE_{name[5:]}"] = value

    def _load_config(self):
        config_path = self.base_dir / "config" / "default.yaml"
        with open(config_path, "r", encoding="utf-8") as f:
            self.config: Dict[str, Any] = yaml.safe_load(f) or {}

        for section in (
            "platform",
            "resilience",
            "turnstile",
            "intelx",
            "hibp",
            "shodan",
            "feeds",
            "koboguard",
            "webhooks",
            "github",
            "urlscan",
            "ai",
            "tor",
            "crawler",
            "logging",
            "output",
        ):
            self.config.setdefault(section, {})

        is_vercel = os.getenv("VERCEL") in ("1", "true", "TRUE")
        serverless_env = os.getenv("ORANFE_SERVERLESS")
        self.config["platform"]["serverless"] = (
            serverless_env.lower() in ("1", "true", "yes")
            if serverless_env is not None
            else is_vercel
        )

        # Platform overrides
        self.config["platform"]["env"] = os.getenv(
            "ORANFE_ENV",
            "production" if is_vercel else self.config["platform"].get("env", "development"),
        )
        self.config["platform"]["host"] = os.getenv(
            "ORANFE_HOST", self.config["platform"].get("host", "127.0.0.1")
        )
        self.config["platform"]["port"] = int(
            os.getenv("ORANFE_PORT", str(self.config["platform"].get("port", 8000)))
        )
        default_db = (
            "/tmp/omni_scraper.db"
            if is_vercel
            else self.config["platform"].get("database_path", "data/omni_scraper.db")
        )
        self.config["platform"]["database_path"] = os.getenv(
            "ORANFE_DATABASE_PATH", default_db
        )
        secret_key = os.getenv(
            "ORANFE_SECRET_KEY", self.config["platform"].get("secret_key", "")
        )
        if not secret_key or secret_key.startswith("replace-with-"):
            secret_key = self._runtime_secret
        self.config["platform"]["secret_key"] = secret_key

        req_verify = os.getenv("ORANFE_REQUIRE_DOMAIN_VERIFICATION")
        if req_verify is not None:
            self.config["platform"]["require_domain_verification"] = req_verify.lower() in (
                "1",
                "true",
                "yes",
            )

        origins_env = os.getenv("ORANFE_ALLOWED_ORIGINS")
        if origins_env:
            self.config["platform"]["allowed_origins"] = [
                o.strip() for o in origins_env.split(",") if o.strip()
            ]

        # Public base URL for canonical/OpenGraph/sitemap links. Taken from config or the host's own
        # environment, never from request headers (a spoofed Host header must not reach cached pages).
        public_url = os.getenv("ORANFE_PUBLIC_URL", "").strip()
        if not public_url:
            vercel_host = os.getenv("VERCEL_PROJECT_PRODUCTION_URL", "").strip()
            public_url = f"https://{vercel_host}" if vercel_host else ""
        self.config["platform"]["public_url"] = public_url.rstrip("/")

        # Resilience overrides
        if os.getenv("ORANFE_RATE_LIMIT_RPS"):
            self.config["resilience"]["rate_limit_rps"] = float(
                os.getenv("ORANFE_RATE_LIMIT_RPS")
            )
        if os.getenv("ORANFE_RATE_LIMIT_BURST"):
            self.config["resilience"]["rate_limit_burst"] = int(
                os.getenv("ORANFE_RATE_LIMIT_BURST")
            )

        # Provider API key overrides
        self.config["intelx"]["api_key"] = os.getenv(
            "INTELX_API_KEY", self.config["intelx"].get("api_key", "")
        )
        self.config["hibp"]["api_key"] = os.getenv(
            "HIBP_API_KEY", self.config["hibp"].get("api_key", "")
        )
        self.config["shodan"]["api_key"] = os.getenv(
            "SHODAN_API_KEY", self.config["shodan"].get("api_key", "")
        )
        self.config["github"]["token"] = os.getenv(
            "GITHUB_TOKEN", self.config["github"].get("token", "")
        )
        self.config["urlscan"]["api_key"] = os.getenv(
            "URLSCAN_API_KEY", self.config["urlscan"].get("api_key", "")
        )

        # Additional OSINT & Threat Intelligence Feed overrides
        feed_env_map = {
            "virustotal_api_key": "VIRUSTOTAL_API_KEY",
            "gti_api_key": "GTI_API_KEY",
            "abuseipdb_api_key": "ABUSEIPDB_API_KEY",
            "otx_api_key": "OTX_API_KEY",
            "greynoise_api_key": "GREYNOISE_API_KEY",
            "censys_api_id": "CENSYS_API_ID",
            "censys_api_secret": "CENSYS_API_SECRET",
            "securitytrails_api_key": "SECURITYTRAILS_API_KEY",
            "leakcheck_api_key": "LEAKCHECK_API_KEY",
            "dehashed_email": "DEHASHED_EMAIL",
            "dehashed_api_key": "DEHASHED_API_KEY",
            "abusech_auth_key": "ABUSECH_AUTH_KEY",
            "ipqs_api_key": "IPQS_API_KEY",
            "twilio_account_sid": "TWILIO_ACCOUNT_SID",
            "twilio_auth_token": "TWILIO_AUTH_TOKEN",
            "hunter_api_key": "HUNTER_API_KEY",
            "tomba_api_key": "TOMBA_API_KEY",
            "tomba_api_secret": "TOMBA_API_SECRET",
            "brave_search_api_key": "BRAVE_SEARCH_API_KEY",
        }
        for cfg_key, env_key in feed_env_map.items():
            self.config["feeds"][cfg_key] = os.getenv(
                env_key, self.config["feeds"].get(cfg_key, "")
            )

        # KòbòGuard Ecosystem Bridge overrides (scam handoff, shared reputation ledger & Telegram Domain Watch)
        # Honor ORANFE_KOBOGUARD_URL or KOBOGUARD_APP_URL; explicit empty value disables the handoff.
        kobo_env = os.getenv("ORANFE_KOBOGUARD_URL")
        if kobo_env is None:
            kobo_env = os.getenv("KOBOGUARD_APP_URL")
        raw_kobo = (
            self.config["koboguard"].get("app_url", "https://koboguard.vercel.app")
            if kobo_env is None
            else kobo_env
        )
        safe_kobo = safe_https_origin(raw_kobo)
        self.config["koboguard"]["app_url"] = safe_kobo
        self.config["platform"]["koboguard_url"] = safe_kobo
        self.config["koboguard"]["api_url"] = safe_https_origin(
            os.getenv("KOBOGUARD_API_URL", self.config["koboguard"].get("api_url", ""))
        )
        self.config["koboguard"]["bridge_token"] = os.getenv(
            "KOBOGUARD_BRIDGE_TOKEN",
            self.config["koboguard"].get("bridge_token", ""),
        )
        self.config["koboguard"]["telegram_bot_token"] = os.getenv(
            "ORANFE_TELEGRAM_BOT_TOKEN",
            os.getenv("TELEGRAM_BOT_TOKEN", self.config["koboguard"].get("telegram_bot_token", "")),
        )
        self.config["koboguard"]["telegram_chat_id"] = os.getenv(
            "ORANFE_TELEGRAM_CHAT_ID",
            os.getenv("KOBOGUARD_TELEGRAM_CHAT_ID", self.config["koboguard"].get("telegram_chat_id", "")),
        )

        # Outbound Alerting Webhook overrides
        self.config["webhooks"]["url"] = os.getenv(
            "ORANFE_WEBHOOK_URL", self.config["webhooks"].get("url", "")
        )
        self.config["webhooks"]["format"] = os.getenv(
            "ORANFE_WEBHOOK_FORMAT", self.config["webhooks"].get("format", "auto")
        )
        if os.getenv("ORANFE_WEBHOOK_MIN_RISK_SCORE"):
            self.config["webhooks"]["min_risk_score"] = int(
                os.getenv("ORANFE_WEBHOOK_MIN_RISK_SCORE")
            )

        # Cloudflare Turnstile bot verification overrides
        self.config["turnstile"]["site_key"] = os.getenv(
            "TURNSTILE_SITE_KEY", self.config["turnstile"].get("site_key", "")
        )
        self.config["turnstile"]["secret"] = os.getenv(
            "TURNSTILE_SECRET",
            os.getenv("TURNSTILE_SECRET_KEY", self.config["turnstile"].get("secret", "")),
        )
        ts_hosts_env = os.getenv("TURNSTILE_HOSTNAMES", "")
        if ts_hosts_env:
            hosts = [h.strip().lower() for h in ts_hosts_env.split(",") if h.strip()]
        else:
            hosts = list(self.config["turnstile"].get("hostnames") or [])
        if is_vercel:
            for vercel_host_var in ("VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_URL"):
                vh = os.getenv(vercel_host_var, "").strip().lower()
                if vh and vh not in hosts:
                    hosts.append(vh)
        self.config["turnstile"]["hostnames"] = hosts

        # Tor overrides
        self.config["tor"]["host"] = os.getenv(
            "TOR_HOST", self.config["tor"].get("host", "127.0.0.1")
        )
        self.config["tor"]["socks_port"] = int(
            os.getenv("TOR_SOCKS_PORT", str(self.config["tor"].get("socks_port", 9050)))
        )
        self.config["tor"]["control_port"] = int(
            os.getenv(
                "TOR_CONTROL_PORT", str(self.config["tor"].get("control_port", 9051))
            )
        )
        self.config["tor"]["password"] = os.getenv(
            "TOR_PASSWORD", self.config["tor"].get("password", "")
        )

        # AI provider overrides
        self.config["ai"]["gemini_api_key"] = os.getenv(
            "GEMINI_API_KEY", self.config["ai"].get("gemini_api_key", "")
        )
        self.config["ai"]["openai_api_key"] = os.getenv(
            "OPENAI_API_KEY", self.config["ai"].get("openai_api_key", "")
        )
        self.config["ai"]["anthropic_api_key"] = os.getenv(
            "ANTHROPIC_API_KEY", self.config["ai"].get("anthropic_api_key", "")
        )
        self.config["ai"]["fast_model"] = os.getenv(
            "ORANFE_AI_FAST_MODEL",
            self.config["ai"].get("fast_model", "gemini-2.5-flash-lite"),
        )
        self.config["ai"]["deep_model"] = os.getenv(
            "ORANFE_AI_DEEP_MODEL",
            self.config["ai"].get("deep_model", "gemini-2.5-flash"),
        )

    def get(self, key: str, default: Any = None) -> Any:
        keys = key.split(".")
        v: Any = self.config
        for k in keys:
            if not isinstance(v, dict):
                return default
            v = v.get(k, None)
            if v is None:
                return default
        return v

    def provider_readiness(self) -> Dict[str, Any]:
        """Return non-sensitive readiness flags for all built-in free and optional keyed feeds."""
        return {
            # Free zero-key feeds (ready out of the box)
            "pwned_passwords_k_anonymity": True,
            "xposedornot_free": True,
            "proxynova_comb_free": True,
            "leakcheck_public_free": True,
            "public_people_osint_free": True,
            "hudson_rock_infostealer_free": True,
            "cisa_kev_catalog_free": True,
            "shodan_internetdb_free": True,
            "crtsh_ct_logs": True,
            "wayback_cdx": True,
            "rdap_dns_osint": True,
            "ripestat_bgp_asn_free": True,
            "dnsbl_reputation_free": True,
            "greynoise_community_free": True,
            "alienvault_otx_free": True,
            "abusech_urlhaus_threatfox": True,
            "ransomware_live_free": True,
            "offline_phone_osint": True,
            "file_metadata_forensics": True,
            "apk_permission_analyser": True,
            "ng_email_security_report": True,
            "crypto_wallet_triage_free": True,
            # Optional keyed enterprise & ecosystem feeds
            "koboguard_reputation_bridge": bool(
                self.get("koboguard.api_url") and self.get("koboguard.bridge_token")
            ),
            "koboguard_telegram_watch": bool(
                self.get("koboguard.telegram_bot_token") and self.get("koboguard.telegram_chat_id")
            ),
            "ipqs_phone_api": bool(self.get("feeds.ipqs_api_key")),
            "twilio_lookup_v2_api": bool(
                self.get("feeds.twilio_account_sid") and self.get("feeds.twilio_auth_token")
            ),
            "intelx_api": bool(self.get("intelx.api_key")),
            "hibp_v3_api": bool(self.get("hibp.api_key")),
            "leakcheck_api": bool(self.get("feeds.leakcheck_api_key")),
            "dehashed_api": bool(
                self.get("feeds.dehashed_email") and self.get("feeds.dehashed_api_key")
            ),
            "hunter_domain_api": bool(self.get("feeds.hunter_api_key")),
            "tomba_domain_api": bool(
                self.get("feeds.tomba_api_key") and self.get("feeds.tomba_api_secret")
            ),
            "brave_search_people_api": bool(self.get("feeds.brave_search_api_key")),
            "shodan_full_api": bool(self.get("shodan.api_key")),
            "virustotal_v3_api": bool(
                self.get("feeds.virustotal_api_key") or self.get("feeds.gti_api_key")
            ),
            "abuseipdb_v2_api": bool(self.get("feeds.abuseipdb_api_key")),
            "censys_v2_api": bool(
                self.get("feeds.censys_api_id") and self.get("feeds.censys_api_secret")
            ),
            "securitytrails_api": bool(self.get("feeds.securitytrails_api_key")),
            "github_code_search": bool(self.get("github.token")),
            "urlscan_api": bool(self.get("urlscan.api_key")),
            "alert_webhook": bool(self.get("webhooks.url")),
            "cloudflare_turnstile": bool(self.get("turnstile.secret")),
            "ai_llm_provider": (
                "gemini"
                if self.get("ai.gemini_api_key")
                else "openai"
                if self.get("ai.openai_api_key")
                else "anthropic"
                if self.get("ai.anthropic_api_key")
                else "deterministic_offline"
            ),
        }


config = Config()
