# PROGRESS.md — Shift Notes

## Current Release: `Oranfe v1.1.0` (Verified)

### Completed & Verified (`./scripts/check_all.sh`)
- **Platform Rename (`Omni-Scraper` -> `Oranfe` / `Ọ̀rànfẹ́`):** Full package migration (`src/oranfe/`), custom Sky-Fire Lightning Shield SVG logo & OG card, celestial amber-obsidian UI polish, `ORANFE_*` env vars, `oranfe_ws` cookie, `oranfe_live_` API keys, and `_oranfe-verify` DNS TXT challenges — with full backward compatibility for `OMNI_*`, `omni_ws`, `omni_live_`, `_omni-verify`, and `omni-scraper` CLI alias.
- **Security Hardening:** Role-escalation guard on API keys (`org_admin`-only), IP-scoped rate limiting, production OpenAPI/docs disabled, `Cache-Control: no-store` on `/api/*`, Turnstile malformed sitekey rejection & hostname normalization, sandbox-safe DNS resolver fallback, and hardened Vercel ASGI path restoration.
- **28 OSINT & Threat-Intel Integrations** (`16` free zero-key feeds active out of the box + `12` optional keyed enterprise feeds & SSRF-safe Slack/Discord/Teams/JSON alert webhooks).
- **Secret Hygiene Scan:** Passed.
- **Flake8 Static Lint:** Passed (`src/`, `tests/`, `evals/`).
- **Pytest Suite:** `61/61` passed in `3.02s`.
- **AI & Security Eval Suite (`evals/run_evals.py`):**
  - Hybrid RAG `Recall@3`: `18/18` (`100.0%`, gate `>= 90%`)
  - OWASP LLM01 Prompt-Injection & Citation Faithfulness: `3/3`
  - Secret & Luhn-PII Extraction + Redaction: `4/4`
  - SSRF Boundary Enforcement: `6/6`
- **All 11 items in `features.json` flipped to `"passes": true`.**
