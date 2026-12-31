"""Organization People, Leadership Names & Corporate Email OSINT Discovery Engine.

Combines zero-key passive public OSINT sources (target website JSON-LD / team / blog / security.txt,
Ubuntu PGP keyserver `uid:` names+emails, GitHub public org/user commit authors, DNS/DMARC/RDAP
contacts) with optional official free-tier people-search APIs (Hunter.io, Tomba.io, Brave Search).
Never bypasses CAPTCHAs or bot gates and never fabricates unverified employee records.
"""

from __future__ import annotations

import asyncio
import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote

import httpx
from bs4 import BeautifulSoup

from ..config.settings import config
from ..core.resilience import CircuitBreakerRegistry, SingleFlightCache
from ..core.security import safe_httpx_get, validate_domain
from ..utils.logger import setup_logger
from .threat_feeds import is_reserved_test_domain

logger = setup_logger(__name__)

EMAIL_VALID_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}$")
ROLE_KEYWORD_RE = re.compile(
    r"\b(CEO|CTO|CISO|COO|CFO|CMO|CIO|CSO|CPO|Founder|Co-Founder|Co-founder|"
    r"Managing Director|Executive Director|Director|Head of|Chief [A-Z][a-z]+|"
    r"VP|Vice President|Engineering Manager|Product Manager|Security Lead|"
    r"Principal Engineer|Staff Engineer|Lead Engineer|Solutions Architect)\b"
)
PERSON_NAME_RE = re.compile(r"^[A-Z][a-zA-Z'\-]{1,22}(?:\s+[A-Z]\.?)?(?:\s+[A-Z][a-zA-Z'\-]{1,22}){1,2}$")
NON_PERSON_WORDS = {
    "about", "contact", "company", "privacy", "policy", "terms", "blog", "home",
    "platform", "product", "products", "security", "compliance", "solutions",
    "pricing", "careers", "support", "resources", "digital", "trust", "cloud",
    "enterprise", "management", "automation", "unified", "posture", "learn",
    "more", "read", "view", "book", "demo", "start", "free", "login", "sign",
    "our", "team", "leadership", "meet", "executive", "board", "advisors",
    "news", "press", "partners", "customers", "case", "studies", "why",
}
IGNORE_EMAIL_LOCAL = {
    "noreply", "no-reply", "donotreply", "do-not-reply", "mailer-daemon",
    "postmaster", "bounce", "bounces", "example", "user", "test",
}


def _is_plausible_person_name(text: str) -> bool:
    clean = " ".join((text or "").strip().split())
    if not clean or len(clean) < 5 or len(clean) > 48:
        return False
    if not PERSON_NAME_RE.match(clean):
        return False
    words = [w.lower().rstrip(".") for w in clean.split()]
    if any(w in NON_PERSON_WORDS for w in words):
        return False
    return True


def _infer_email_pattern(emails: List[str], people: List[Dict[str, Any]]) -> str:
    """Infer corporate email naming pattern (e.g. '{first}.{last}') from observed named emails."""
    by_email = {
        str(p.get("email") or "").lower(): str(p.get("name") or "").strip()
        for p in people
        if p.get("email") and p.get("name")
    }
    counts: Dict[str, int] = {}
    for em, full_name in by_email.items():
        local = em.split("@", 1)[0].lower()
        parts = [re.sub(r"[^a-z]", "", w.lower()) for w in full_name.split() if len(w) > 1]
        if len(parts) < 2:
            continue
        first, last = parts[0], parts[-1]
        if not first or not last:
            continue
        if local == f"{first}.{last}":
            counts["{first}.{last}"] = counts.get("{first}.{last}", 0) + 1
        elif local == first:
            counts["{first}"] = counts.get("{first}", 0) + 1
        elif local == f"{first[0]}{last}":
            counts["{f}{last}"] = counts.get("{f}{last}", 0) + 1
        elif local == f"{first}{last}":
            counts["{first}{last}"] = counts.get("{first}{last}", 0) + 1
        elif local == f"{first}_{last}":
            counts["{first}_{last}"] = counts.get("{first}_{last}", 0) + 1
    if not counts:
        # Check dot-separated local parts as weak structural signal
        dot_names = [
            e.split("@", 1)[0]
            for e in emails
            if "." in e.split("@", 1)[0]
            and e.split("@", 1)[0].split(".")[0].isalpha()
            and e.split("@", 1)[0].split(".")[-1].isalpha()
        ]
        return "{first}.{last}" if len(dot_names) >= 2 else ""
    return max(counts.items(), key=lambda kv: kv[1])[0]


def generate_candidate_emails(name: str, domain: str, pattern: str = "") -> List[str]:
    """Generate likely corporate email permutations for a verified public employee name."""
    parts = [re.sub(r"[^a-z]", "", w.lower()) for w in (name or "").split() if len(re.sub(r"[^a-z]", "", w.lower())) >= 2]
    if len(parts) < 2:
        return []
    first, last = parts[0], parts[-1]
    ordered: List[str] = []
    if pattern == "{first}.{last}":
        ordered.append(f"{first}.{last}@{domain}")
    elif pattern == "{first}":
        ordered.append(f"{first}@{domain}")
    elif pattern == "{f}{last}":
        ordered.append(f"{first[0]}{last}@{domain}")
    elif pattern == "{first}{last}":
        ordered.append(f"{first}{last}@{domain}")
    elif pattern == "{first}_{last}":
        ordered.append(f"{first}_{last}@{domain}")
    for cand in (f"{first}.{last}@{domain}", f"{first}@{domain}", f"{first[0]}{last}@{domain}"):
        if cand not in ordered:
            ordered.append(cand)
    return ordered[:3]


class PeopleAndStaffOSINT:
    """Multi-source organization staff name & email OSINT collector."""

    def __init__(
        self,
        cache: Optional[SingleFlightCache] = None,
        circuits: Optional[CircuitBreakerRegistry] = None,
    ):
        self.cache = cache or SingleFlightCache(default_ttl=1200)
        self.circuits = circuits or CircuitBreakerRegistry()
        self.timeout = float(config.get("resilience.http_timeout_seconds", 10))
        self.github_token = config.get("github.token", "")
        self.hunter_key = config.get("feeds.hunter_api_key", "")
        self.tomba_key = config.get("feeds.tomba_api_key", "")
        self.tomba_secret = config.get("feeds.tomba_api_secret", "")
        self.brave_key = config.get("feeds.brave_search_api_key", "")

    @staticmethod
    def _clean_domain_emails(text: str, domain: str) -> List[str]:
        email_re = re.compile(r"\b([a-zA-Z][a-zA-Z0-9._+-]{1,40}@" + re.escape(domain) + r")\b", re.I)
        out: set[str] = set()
        for match in email_re.findall(text or ""):
            addr = match.strip().lower()
            local = addr.split("@", 1)[0]
            if local in IGNORE_EMAIL_LOCAL or any(
                local.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".svg", ".webp", ".css", ".js")
            ):
                continue
            if EMAIL_VALID_RE.match(addr):
                out.add(addr)
        return sorted(out)

    @staticmethod
    def _extract_people_from_html(html: str, domain: str) -> Tuple[List[Dict[str, Any]], List[str]]:
        """Extract verified JSON-LD Person schemas, meta authors, team cards, and real @domain emails (excluding form placeholders)."""
        # Strip HTML form input placeholders (e.g., placeholder="john@company.com") before email extraction
        cleaned_for_emails = re.sub(r'\bplaceholder\s*=\s*["\'][^"\']*["\']', " ", html or "", flags=re.I)
        cleaned_for_emails = re.sub(r"<input\b[^>]*>", " ", cleaned_for_emails, flags=re.I)
        emails = PeopleAndStaffOSINT._clean_domain_emails(cleaned_for_emails, domain)
        people: List[Dict[str, Any]] = []
        seen_names: set[str] = set()

        def _add_person(name: str, *, role: str = "", email: str = "", linkedin: str = "", source: str = "website") -> None:
            clean_name = " ".join((name or "").strip().split())
            if not _is_plausible_person_name(clean_name):
                return
            key = clean_name.lower()
            if key in seen_names:
                return
            seen_names.add(key)
            clean_em = email.strip().lower() if (email and email.strip().lower().endswith(f"@{domain}")) else ""
            people.append(
                {
                    "name": clean_name,
                    "role": " ".join((role or "").strip().split())[:80],
                    "email": clean_em,
                    "linkedin": linkedin if linkedin.startswith("https://") else "",
                    "source": source,
                }
            )

        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return people, emails

        # 1. JSON-LD Person / author / founder / employee structured data
        def _walk_jsonld(node: Any) -> None:
            if isinstance(node, list):
                for item in node[:40]:
                    _walk_jsonld(item)
                return
            if not isinstance(node, dict):
                return
            ntype = str(node.get("@type") or "").lower()
            if ntype == "person" and node.get("name"):
                same_as = node.get("sameAs") or []
                if isinstance(same_as, str):
                    same_as = [same_as]
                li = next((str(u) for u in same_as if "linkedin.com/in/" in str(u).lower()), "")
                em = str(node.get("email") or "").replace("mailto:", "").strip().lower()
                _add_person(
                    str(node.get("name")),
                    role=str(node.get("jobTitle") or ""),
                    email=em,
                    linkedin=li,
                    source="website_jsonld",
                )
            for key in ("author", "founder", "founders", "employee", "employees", "member", "members", "@graph"):
                if key in node:
                    _walk_jsonld(node[key])

        for sc in soup.find_all("script", type="application/ld+json")[:12]:
            try:
                parsed = json.loads(sc.string or "")
                _walk_jsonld(parsed)
            except Exception:
                continue

        # 2. <meta name="author"> / article:author
        for meta in soup.find_all("meta"):
            mname = str(meta.get("name") or meta.get("property") or "").lower()
            if mname in ("author", "article:author"):
                _add_person(str(meta.get("content") or ""), role="Author", source="website_meta")

        # 3. Leadership / team cards: short role string adjacent to a plausible person name heading
        for tag in soup.find_all(["h2", "h3", "h4", "h5", "p", "span", "div"]):
            txt = " ".join(tag.get_text(" ", strip=True).split())
            if not (3 <= len(txt) <= 75) or not ROLE_KEYWORD_RE.search(txt):
                continue
            for sib in (
                tag.find_previous_sibling(["h2", "h3", "h4", "h5", "p", "span", "div"]),
                tag.find_next_sibling(["h2", "h3", "h4", "h5", "p", "span", "div"]),
            ):
                if not sib:
                    continue
                sib_txt = " ".join(sib.get_text(" ", strip=True).split())
                if sib_txt != txt and _is_plausible_person_name(sib_txt):
                    _add_person(sib_txt, role=txt, source="website_team")
                    break
            if len(people) >= 20:
                break

        return people[:20], emails

    async def collect_website_people(self, domain: str) -> Dict[str, Any]:
        """SSRF-safe crawl of public homepage + about/team/leadership/contact/security.txt pages."""
        clean = validate_domain(domain)
        if is_reserved_test_domain(clean):
            return {"source": "website", "status": "skipped", "people": [], "emails": []}

        people: List[Dict[str, Any]] = []
        emails: set[str] = set()
        discovered_paths = {"/", "/contact", "/contact-us", "/about-us", "/.well-known/security.txt"}

        async def _fetch(path: str) -> Optional[str]:
            try:
                resp = await safe_httpx_get(
                    f"https://{clean}{path}",
                    headers={"User-Agent": "Oranfe/1.2"},
                    timeout=3.5,
                    max_redirects=2,
                )
                if resp.status_code == 200 and len(resp.text) <= 600_000:
                    return resp.text
            except Exception:
                return None
            return None

        home_html = await _fetch("/")
        if home_html:
            hp, he = self._extract_people_from_html(home_html, clean)
            people.extend(hp)
            emails.update(he)
            # Follow relevant internal team/leadership/about/blog paths discovered on homepage
            for href in re.findall(r'href=["\'](/[^"\'#?]+)', home_html):
                low = href.lower()
                if any(k in low for k in ("team", "leader", "about", "company", "people", "founder", "contact")):
                    discovered_paths.add(href)
                    if len(discovered_paths) >= 7:
                        break

        extra_paths = [p for p in sorted(discovered_paths) if p != "/"][:6]
        if extra_paths:
            pages = await asyncio.gather(*[_fetch(p) for p in extra_paths], return_exceptions=True)
            for html in pages:
                if isinstance(html, str) and html:
                    pp, pe = self._extract_people_from_html(html, clean)
                    people.extend(pp)
                    emails.update(pe)

        return {"source": "website", "status": "ok", "people": people, "emails": sorted(emails)}

    async def collect_pgp_people(self, domain: str) -> Dict[str, Any]:
        """Query Ubuntu public OpenPGP HKP keyserver for staff full names + @<domain> emails."""
        clean = validate_domain(domain)
        if is_reserved_test_domain(clean):
            return {"source": "ubuntu_pgp", "status": "skipped", "people": [], "emails": []}
        try:
            async with httpx.AsyncClient(timeout=3.5) as client:
                resp = await client.get(
                    "https://keyserver.ubuntu.com/pks/lookup",
                    params={"op": "index", "options": "mr", "search": f"@{clean}"},
                    headers={"User-Agent": "Oranfe/1.2"},
                )
                if resp.status_code == 404:
                    return {"source": "ubuntu_pgp", "status": "clean", "people": [], "emails": []}
                if resp.status_code != 200:
                    return {"source": "ubuntu_pgp", "status": "degraded", "people": [], "emails": []}
                people: List[Dict[str, Any]] = []
                emails: set[str] = set()
                for line in resp.text.splitlines():
                    if not line.startswith("uid:"):
                        continue
                    uid_raw = unquote(line.split(":", 2)[1])
                    m = re.search(r"([a-zA-Z0-9._%+-]+@" + re.escape(clean) + r")", uid_raw, re.I)
                    if not m:
                        continue
                    addr = m.group(1).lower()
                    emails.add(addr)
                    name_part = re.sub(r"\([^)]*\)", "", uid_raw.split("<")[0]).strip()
                    people.append(
                        {
                            "name": name_part if len(name_part) >= 3 else "",
                            "role": "PGP Keyholder",
                            "email": addr,
                            "linkedin": "",
                            "source": "ubuntu_pgp",
                        }
                    )
                return {"source": "ubuntu_pgp", "status": "ok", "people": people[:20], "emails": sorted(emails)}
        except Exception:
            return {"source": "ubuntu_pgp", "status": "unavailable", "people": [], "emails": []}

    async def collect_github_people(self, domain: str) -> Dict[str, Any]:
        """Discover developer names & @<domain> commit emails from public GitHub repos."""
        clean = validate_domain(domain)
        if is_reserved_test_domain(clean):
            return {"source": "github_people", "status": "skipped", "people": [], "emails": []}
        brand = clean.split(".")[0]
        headers = {"User-Agent": "Oranfe/1.2", "Accept": "application/vnd.github+json"}
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"
        people: List[Dict[str, Any]] = []
        emails: set[str] = set()
        try:
            async with httpx.AsyncClient(timeout=4.5) as client:
                # 1. Search users mentioning the domain
                u_resp = await client.get(
                    "https://api.github.com/search/users",
                    params={"q": clean, "per_page": 6},
                    headers=headers,
                )
                logins: List[str] = []
                if u_resp.status_code == 200:
                    for item in (u_resp.json() or {}).get("items") or []:
                        lg = str(item.get("login") or "").strip()
                        if lg and lg not in logins:
                            logins.append(lg)
                # 2. Check exact brand org/user login if different
                if len(brand) >= 3 and brand not in [lg.lower() for lg in logins]:
                    logins.append(brand)

                # 3. Inspect up to 3 public repos for commit authors using @<domain> emails
                for lg in logins[:2]:
                    r_resp = await client.get(
                        f"https://api.github.com/users/{lg}/repos",
                        params={"per_page": 3, "sort": "updated"},
                        headers=headers,
                    )
                    if r_resp.status_code != 200:
                        continue
                    repos = r_resp.json()
                    if not isinstance(repos, list):
                        continue
                    for repo in repos[:2]:
                        if repo.get("fork"):
                            continue
                        full_name = repo.get("full_name")
                        if not full_name:
                            continue
                        c_resp = await client.get(
                            f"https://api.github.com/repos/{full_name}/commits",
                            params={"per_page": 10},
                            headers=headers,
                        )
                        if c_resp.status_code != 200:
                            continue
                        for cm in c_resp.json() or []:
                            au = (cm.get("commit") or {}).get("author") or {}
                            em = str(au.get("email") or "").strip().lower()
                            nm = str(au.get("name") or "").strip()
                            if em.endswith(f"@{clean}") and EMAIL_VALID_RE.match(em):
                                emails.add(em)
                                people.append(
                                    {
                                        "name": nm,
                                        "role": "GitHub Committer",
                                        "email": em,
                                        "linkedin": "",
                                        "source": "github_commits",
                                    }
                                )
            return {"source": "github_people", "status": "ok", "people": people[:20], "emails": sorted(emails)}
        except Exception:
            return {"source": "github_people", "status": "unavailable", "people": [], "emails": []}

    @staticmethod
    def _extract_names_from_wiki_text(wikitext: str, extract: str) -> List[Dict[str, Any]]:
        """Extract founder/CEO/key_people names from Wikipedia infobox wikitext and intro summary."""
        people: List[Dict[str, Any]] = []
        seen: set[str] = set()

        def _add(name: str, role: str) -> None:
            clean = " ".join((name or "").strip().split())
            if not _is_plausible_person_name(clean) or clean.lower() in seen:
                return
            seen.add(clean.lower())
            people.append({"name": clean, "role": role, "email": "", "linkedin": "", "source": "wikipedia"})

        # 1. Infobox | founder = / | key_people = / | ceo =
        for field, default_role in (("founder", "Founder"), ("founders", "Founder"), ("key_people", "Executive"), ("ceo", "CEO")):
            m = re.search(rf"^\|\s*{field}\s*=\s*(.+)$", wikitext or "", re.M | re.I)
            if not m:
                continue
            val = re.sub(r"<ref[^>]*>.*?</ref>", "", m.group(1), flags=re.I)
            val = re.sub(r"\{\{[^}|]+\|([^}]+)\}\}", r"\1", val)
            val = re.sub(r"\[\[(?:[^|\]]+\|)?([^\]]+)\]\]", r"\1", val)
            for chunk in re.split(r"[,;\n•*]|<br\s*/?>|\band\b", val):
                role_match = ROLE_KEYWORD_RE.search(chunk)
                role = role_match.group(0) if role_match else default_role
                cand = re.sub(r"\([^)]*\)", "", chunk).strip(" |[]{}")
                _add(cand, role)

        # 2. Intro sentence: "Founded in YYYY by <Name> and <Name>"
        m_intro = re.search(
            r"\b[Ff]ounded\b[^.]{0,60}\bby\s+([A-Z][a-zA-Z'\-]+(?:\s+[A-Z]\.?)?\s+[A-Z][a-zA-Z'\-]+(?:\s+and\s+[A-Z][a-zA-Z'\-]+(?:\s+[A-Z]\.?)?\s+[A-Z][a-zA-Z'\-]+)*)",
            extract or "",
        )
        if m_intro:
            for part in re.split(r"\s+and\s+|,\s*", m_intro.group(1)):
                _add(part.strip(), "Founder")

        return people[:10]

    async def collect_wikipedia_people(self, domain: str) -> Dict[str, Any]:
        """Free zero-key Wikipedia API leadership & founder lookup."""
        clean = validate_domain(domain)
        if is_reserved_test_domain(clean):
            return {"source": "wikipedia", "status": "skipped", "people": [], "emails": []}
        brand = clean.split(".")[0].capitalize()
        if len(brand) < 3:
            return {"source": "wikipedia", "status": "skipped", "people": [], "emails": []}
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.get(
                    "https://en.wikipedia.org/w/api.php",
                    params={
                        "action": "query",
                        "titles": brand,
                        "prop": "extracts|revisions",
                        "rvprop": "content",
                        "rvsection": 0,
                        "exintro": 1,
                        "explaintext": 1,
                        "redirects": 1,
                        "format": "json",
                    },
                    headers={"User-Agent": "Oranfe/1.2"},
                )
                if resp.status_code != 200:
                    return {"source": "wikipedia", "status": "degraded", "people": [], "emails": []}
                pages = ((resp.json() or {}).get("query") or {}).get("pages") or {}
                people: List[Dict[str, Any]] = []
                for pid, page in pages.items():
                    if str(pid) == "-1":
                        continue
                    extract = str(page.get("extract") or "")
                    # Guard against unrelated Wikipedia pages (require company/tech/bank/fintech/brand context)
                    if not re.search(r"\b(company|fintech|bank|technology|software|platform|startup|corporation|cybersecurity|payments)\b", extract, re.I):
                        continue
                    revs = page.get("revisions") or []
                    wikitext = str((revs[0].get("*") or revs[0].get("slots", {}).get("main", {}).get("*") or "") if revs else "")
                    people.extend(self._extract_names_from_wiki_text(wikitext, extract))
                return {"source": "wikipedia", "status": "ok", "people": people[:10], "emails": []}
        except Exception:
            return {"source": "wikipedia", "status": "unavailable", "people": [], "emails": []}

    @staticmethod
    def _extract_names_from_news_titles(titles: List[str], brand: str) -> List[Dict[str, Any]]:
        """Extract executive names + titles from structured press headlines mentioning the brand."""
        people: List[Dict[str, Any]] = []
        seen: set[str] = set()
        brand_low = brand.lower()

        def _add(name: str, role: str) -> None:
            clean = " ".join((name or "").strip().split())
            if not _is_plausible_person_name(clean) or clean.lower() in seen or brand_low in clean.lower():
                return
            seen.add(clean.lower())
            people.append({"name": clean, "role": role[:70], "email": "", "linkedin": "", "source": "google_news_rss"})

        # Patterns:
        # 1) "Tosin Eniolorunda - Co-founder and Group CEO, Moniepoint Group - Outlet"
        # 2) "Shola Akinlade, CEO of Paystack, ..."
        # 3) "Moniepoint CEO Tosin Eniolorunda ..."
        name_pat = r"([A-Z][a-zA-Z'\-]{1,20}(?:\s+[A-Z]\.?)?\s+[A-Z][a-zA-Z'\-]{1,20})"
        role_pat = r"((?:Co-?[Ff]ounder(?:\s+and\s+(?:Group\s+)?)?)?(?:Group\s+)?(?:CEO|CTO|CISO|COO|CFO|Founder|Managing Director|Chief Executive|Chief Technology Officer))"
        for raw_title in titles:
            title = str(raw_title or "").strip()
            if brand_low not in title.lower():
                continue
            # Strip trailing " - Publication Name"
            headline = re.sub(r"\s+[-–—]\s+[^-–—]{2,45}$", "", title).strip()
            m1 = re.match(rf"^{name_pat}\s*[-–—,:]\s*({role_pat}[^,\-–—]*)", headline)
            if m1:
                _add(m1.group(1), m1.group(2).strip())
                continue
            m2 = re.search(rf"\b{re.escape(brand)}(?:'s|’s)?\s+{role_pat}\s+{name_pat}\b", headline, re.I)
            if m2:
                _add(m2.group(2), m2.group(1).strip())
                continue
            m3 = re.search(rf"\b{name_pat},\s*{role_pat}\s+(?:of|at)\s+{re.escape(brand)}\b", headline, re.I)
            if m3:
                _add(m3.group(1), m3.group(2).strip())
        return people[:10]

    async def collect_news_rss_people(self, domain: str) -> Dict[str, Any]:
        """Free zero-key official Google News RSS executive/founder headline extractor."""
        clean = validate_domain(domain)
        if is_reserved_test_domain(clean):
            return {"source": "google_news_rss", "status": "skipped", "people": [], "emails": []}
        brand = clean.split(".")[0]
        if len(brand) < 3:
            return {"source": "google_news_rss", "status": "skipped", "people": [], "emails": []}
        try:
            q = quote(f'"{brand}" (CEO OR founder OR CTO OR CISO)')
            url = f"https://news.google.com/rss/search?q={q}&hl=en-US&gl=US&ceid=US:en"
            async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as client:
                resp = await client.get(url, headers={"User-Agent": "Oranfe/1.2"})
                if resp.status_code != 200 or "<rss" not in resp.text:
                    return {"source": "google_news_rss", "status": "degraded", "people": [], "emails": []}
                root = ET.fromstring(resp.text)
                titles = [it.findtext("title") or "" for it in root.findall(".//item")[:15]]
                people = self._extract_names_from_news_titles(titles, brand)
                return {"source": "google_news_rss", "status": "ok", "people": people, "emails": []}
        except Exception:
            return {"source": "google_news_rss", "status": "unavailable", "people": [], "emails": []}

    async def query_hunter_domain(self, domain: str) -> Dict[str, Any]:
        """Optional free-tier Hunter.io Domain Search (50 free credits/mo — full names, roles, emails & pattern)."""
        if not self.hunter_key:
            return {"source": "hunter_io", "status": "not_configured", "people": [], "emails": [], "pattern": ""}
        clean = validate_domain(domain)
        cache_key = f"hunter:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("hunter_io")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=min(self.timeout, 8.0)) as client:
                    resp = await client.get(
                        "https://api.hunter.io/v2/domain-search",
                        params={"domain": clean, "limit": 25, "api_key": self.hunter_key},
                        headers={"User-Agent": "Oranfe/1.2"},
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"source": "hunter_io", "status": "degraded", "people": [], "emails": [], "pattern": ""}
                    data = (resp.json() or {}).get("data") or {}
                    pattern = str(data.get("pattern") or "")
                    people: List[Dict[str, Any]] = []
                    emails: List[str] = []
                    for row in data.get("emails") or []:
                        if not isinstance(row, dict):
                            continue
                        em = str(row.get("value") or "").strip().lower()
                        fn = str(row.get("first_name") or "").strip()
                        ln = str(row.get("last_name") or "").strip()
                        full = f"{fn} {ln}".strip()
                        role = str(row.get("position") or row.get("department") or "").strip()
                        li = str(row.get("linkedin") or "").strip()
                        if em and EMAIL_VALID_RE.match(em):
                            emails.append(em)
                        if full or em:
                            people.append(
                                {
                                    "name": full,
                                    "role": role,
                                    "email": em,
                                    "linkedin": li if li.startswith("https://") else "",
                                    "source": "hunter_io",
                                }
                            )
                    return {
                        "source": "hunter_io",
                        "status": "ok",
                        "people": people[:25],
                        "emails": sorted(set(emails)),
                        "pattern": pattern,
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception:
            return {"source": "hunter_io", "status": "unavailable", "people": [], "emails": [], "pattern": ""}

    async def query_tomba_domain(self, domain: str) -> Dict[str, Any]:
        """Optional free-tier Tomba.io Domain Search (25 free searches/mo — staff names, roles & emails)."""
        if not (self.tomba_key and self.tomba_secret):
            return {"source": "tomba_io", "status": "not_configured", "people": [], "emails": [], "pattern": ""}
        clean = validate_domain(domain)
        cache_key = f"tomba:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("tomba_io")

            async def _req() -> Dict[str, Any]:
                async with httpx.AsyncClient(timeout=min(self.timeout, 8.0)) as client:
                    resp = await client.get(
                        "https://api.tomba.io/v1/domain-search",
                        params={"domain": clean, "limit": 25},
                        headers={
                            "X-Tomba-Key": self.tomba_key,
                            "X-Tomba-Secret": self.tomba_secret,
                            "User-Agent": "Oranfe/1.2",
                        },
                    )
                    if resp.status_code >= 500 or resp.status_code == 429:
                        resp.raise_for_status()
                    if resp.status_code != 200:
                        return {"source": "tomba_io", "status": "degraded", "people": [], "emails": [], "pattern": ""}
                    data = (resp.json() or {}).get("data") or {}
                    meta = data.get("organization") or {}
                    pattern = str(meta.get("pattern") or "")
                    people: List[Dict[str, Any]] = []
                    emails: List[str] = []
                    for row in data.get("emails") or []:
                        if not isinstance(row, dict):
                            continue
                        em = str(row.get("email") or "").strip().lower()
                        full = str(row.get("full_name") or f"{row.get('first_name') or ''} {row.get('last_name') or ''}").strip()
                        role = str(row.get("position") or row.get("department") or "").strip()
                        li = str(row.get("linkedin") or "").strip()
                        if em and EMAIL_VALID_RE.match(em):
                            emails.append(em)
                        if full or em:
                            people.append(
                                {
                                    "name": full,
                                    "role": role,
                                    "email": em,
                                    "linkedin": li if li.startswith("https://") else "",
                                    "source": "tomba_io",
                                }
                            )
                    return {
                        "source": "tomba_io",
                        "status": "ok",
                        "people": people[:25],
                        "emails": sorted(set(emails)),
                        "pattern": pattern,
                    }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception:
            return {"source": "tomba_io", "status": "unavailable", "people": [], "emails": [], "pattern": ""}

    async def query_brave_staff(self, domain: str) -> Dict[str, Any]:
        """Optional free-tier Brave Search API (2,000 free queries/mo — official JSON search, zero CAPTCHA)."""
        if not self.brave_key:
            return {"source": "brave_search", "status": "not_configured", "people": [], "emails": []}
        clean = validate_domain(domain)
        brand = clean.split(".")[0]
        cache_key = f"brave_people:{clean}"

        async def _load() -> Dict[str, Any]:
            cb = self.circuits.get("brave_search")

            async def _req() -> Dict[str, Any]:
                headers = {
                    "X-Subscription-Token": self.brave_key,
                    "Accept": "application/json",
                    "User-Agent": "Oranfe/1.2",
                }
                people: List[Dict[str, Any]] = []
                emails: set[str] = set()
                async with httpx.AsyncClient(timeout=min(self.timeout, 8.0)) as client:
                    q1 = await client.get(
                        "https://api.search.brave.com/res/v1/web/search",
                        params={"q": f'site:linkedin.com/in "{brand}"', "count": 15},
                        headers=headers,
                    )
                    q2 = await client.get(
                        "https://api.search.brave.com/res/v1/web/search",
                        params={"q": f'"@{clean}"', "count": 10},
                        headers=headers,
                    )
                    if q1.status_code == 200:
                        for item in ((q1.json() or {}).get("web") or {}).get("results") or []:
                            title = str(item.get("title") or "")
                            url = str(item.get("url") or "")
                            # Typical LinkedIn title: "Ada Lovelace - CTO - Cybervergent | LinkedIn"
                            cleaned = re.sub(r"\s*\|\s*LinkedIn.*$", "", title, flags=re.I).strip()
                            parts = [p.strip() for p in re.split(r"\s+[-–—]\s+", cleaned) if p.strip()]
                            if parts and _is_plausible_person_name(parts[0]):
                                people.append(
                                    {
                                        "name": parts[0],
                                        "role": parts[1][:80] if len(parts) > 1 else "",
                                        "email": "",
                                        "linkedin": url if "linkedin.com/in/" in url.lower() else "",
                                        "source": "brave_linkedin_index",
                                    }
                                )
                    if q2.status_code == 200:
                        for item in ((q2.json() or {}).get("web") or {}).get("results") or []:
                            blob = f"{item.get('title', '')} {item.get('description', '')}"
                            for em in self._clean_domain_emails(blob, clean):
                                emails.add(em)
                return {
                    "source": "brave_search",
                    "status": "ok",
                    "people": people[:20],
                    "emails": sorted(emails),
                }

            return await cb.call(_req)

        try:
            data, _ = await self.cache.get_or_load(cache_key, _load, ttl=1800)
            return dict(data)
        except Exception:
            return {"source": "brave_search", "status": "unavailable", "people": [], "emails": []}

    async def discover_staff(
        self, domain: str, *, seed_blobs: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """Run all passive zero-key + configured free-tier people & email collectors concurrently."""
        clean = validate_domain(domain)
        seed_emails: set[str] = set()
        for blob in (seed_blobs or []):
            seed_emails.update(self._clean_domain_emails(str(blob), clean))

        web_res, pgp_res, gh_res, wiki_res, news_res, hunter_res, tomba_res, brave_res = await asyncio.gather(
            self.collect_website_people(clean),
            self.collect_pgp_people(clean),
            self.collect_github_people(clean),
            self.collect_wikipedia_people(clean),
            self.collect_news_rss_people(clean),
            self.query_hunter_domain(clean),
            self.query_tomba_domain(clean),
            self.query_brave_staff(clean),
            return_exceptions=True,
        )

        merged_people: Dict[str, Dict[str, Any]] = {}
        all_emails: set[str] = set(seed_emails)
        sources_used: List[str] = []
        pattern = ""

        for res in (hunter_res, tomba_res, brave_res, wiki_res, news_res, web_res, pgp_res, gh_res):
            if not isinstance(res, dict):
                continue
            if res.get("status") == "ok":
                sources_used.append(str(res.get("source") or "osint"))
            if not pattern and res.get("pattern"):
                pattern = str(res["pattern"])
            for em in res.get("emails") or []:
                if EMAIL_VALID_RE.match(em):
                    all_emails.add(em.lower())
            for p in res.get("people") or []:
                em = str(p.get("email") or "").strip().lower()
                nm = str(p.get("name") or "").strip()
                key = em or nm.lower()
                if not key:
                    continue
                if key not in merged_people:
                    merged_people[key] = {
                        "name": nm,
                        "role": str(p.get("role") or "").strip(),
                        "email": em,
                        "linkedin": str(p.get("linkedin") or "").strip(),
                        "source": str(p.get("source") or "osint"),
                    }
                else:
                    existing = merged_people[key]
                    if not existing["name"] and nm:
                        existing["name"] = nm
                    if not existing["role"] and p.get("role"):
                        existing["role"] = str(p["role"]).strip()
                    if not existing["email"] and em:
                        existing["email"] = em
                    if not existing["linkedin"] and p.get("linkedin"):
                        existing["linkedin"] = str(p["linkedin"]).strip()

        people_list = list(merged_people.values())[:25]
        sorted_emails = sorted(all_emails)[:25]
        if not pattern:
            pattern = _infer_email_pattern(sorted_emails, people_list)

        # Build pattern-derived email candidates for named staff who don't yet have a published email
        candidate_map: Dict[str, Dict[str, Any]] = {}
        for p in people_list:
            if p.get("name") and not p.get("email"):
                for cand in generate_candidate_emails(p["name"], clean, pattern):
                    if cand not in all_emails and cand not in candidate_map:
                        candidate_map[cand] = p

        configured_people_apis = [
            name
            for name, ok in (
                ("Hunter.io", bool(self.hunter_key)),
                ("Tomba.io", bool(self.tomba_key and self.tomba_secret)),
                ("Brave Search", bool(self.brave_key)),
            )
            if ok
        ]
        return {
            "domain": clean,
            "people": people_list,
            "emails": sorted_emails,
            "candidate_email_map": candidate_map,
            "email_pattern": pattern,
            "sources_queried": sources_used,
            "configured_people_apis": configured_people_apis,
        }
