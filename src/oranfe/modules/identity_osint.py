"""Identity & Artifact OSINT: Offline-First Phone Intel, Username Footprint Discovery, and Pure-Python File Metadata Forensics."""

from __future__ import annotations

import asyncio
import hashlib
import io
import re
import struct
from typing import Any, Dict, List, Optional
from urllib.parse import quote
import xml.etree.ElementTree as ET
import zipfile
import zlib

import httpx
import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, timezone as pn_tz

from ..core.resilience import SingleFlightCache
from .pii_secret_scanner import mask_sensitive, scan_text_for_exposure

PHONE_TYPE_LABELS = {
    PhoneNumberType.MOBILE: "MOBILE",
    PhoneNumberType.FIXED_LINE: "FIXED_LINE",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
    PhoneNumberType.VOIP: "VOIP",
    PhoneNumberType.TOLL_FREE: "TOLL_FREE",
    PhoneNumberType.PREMIUM_RATE: "PREMIUM_RATE",
    PhoneNumberType.SHARED_COST: "SHARED_COST",
    PhoneNumberType.PAGER: "PAGER",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.UNKNOWN: "UNKNOWN",
}


def analyze_phone_offline(phone_number: str, default_region: str = "NG") -> Dict[str, Any]:
    """
    100% offline E.164 phone intelligence — ZERO external API calls or phone number leakage!
    Returns country, original carrier, timezone, line type (mobile vs VoIP), and scoped passive pivot links.
    """
    raw = (phone_number or "").strip()
    if not raw:
        raise ValueError("Phone number is required.")
    try:
        parsed = phonenumbers.parse(raw, None if raw.startswith("+") else default_region)
    except phonenumbers.NumberParseException as exc:
        raise ValueError(f"Could not parse phone number {raw!r}: {exc}") from exc

    valid = phonenumbers.is_valid_number(parsed)
    possible = phonenumbers.is_possible_number(parsed)
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national_fmt = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    national_compact = re.sub(r"\D", "", national_fmt)
    bare_digits = re.sub(r"\D", "", e164)
    region_code = phonenumbers.region_code_for_number(parsed) or "UNKNOWN"
    location = geocoder.description_for_number(parsed, "en") or "Unknown"
    orig_carrier = carrier.name_for_number(parsed, "en") or "Unknown / Ported"
    timezones = list(pn_tz.time_zones_for_number(parsed))
    num_type = PHONE_TYPE_LABELS.get(phonenumbers.number_type(parsed), "UNKNOWN")
    is_voip = num_type == "VOIP"

    masked = mask_sensitive(e164, "phone_number")
    dork_terms = f'"{e164}" OR "{national_compact}"' if national_compact and national_compact != bare_digits else f'"{e164}"'
    scoped_dorks = [
        f'"{e164}" OR "{intl}"' + (f' OR "{national_compact}"' if national_compact else ""),
        f'site:pastebin.com {dork_terms}',
        f'site:github.com {dork_terms}',
    ]
    pivot_links = [
        {
            "label": "Web & scam mentions",
            "url": f"https://www.google.com/search?q={quote(scoped_dorks[0])}",
        },
        {
            "label": "Pastebin leak dork",
            "url": f"https://www.google.com/search?q={quote(scoped_dorks[1])}",
        },
        {
            "label": "GitHub code dork",
            "url": f"https://www.google.com/search?q={quote(scoped_dorks[2])}",
        },
    ]
    if region_code != "UNKNOWN" and (national_compact or bare_digits):
        pivot_links.append(
            {
                "label": "Truecaller directory",
                "url": f"https://www.truecaller.com/search/{region_code.lower()}/{quote(national_compact or bare_digits)}",
            }
        )

    base_evidence: Dict[str, Any] = {
        "valid": valid,
        "line_type": num_type,
        "region": region_code,
        "location": location,
        "original_carrier": orig_carrier,
        "timezones": timezones,
        "scoped_dorks": scoped_dorks,
        "pivot_links": pivot_links,
    }

    findings: List[Dict[str, Any]] = []
    if is_voip:
        findings.append(
            {
                "collector": "phone_osint_offline",
                "category": "identity_intel",
                "severity": "medium",
                "title": f"VoIP Number Classification Detected ({region_code})",
                "entity_type": "phone",
                "normalized_value": masked,
                "confidence": "verified",
                "evidence": base_evidence,
            }
        )
    else:
        findings.append(
            {
                "collector": "phone_osint_offline",
                "category": "identity_intel",
                "severity": "info",
                "title": f"Offline Phone Intelligence: {num_type} ({region_code} — {orig_carrier})",
                "entity_type": "phone",
                "normalized_value": masked,
                "confidence": "verified",
                "evidence": base_evidence,
            }
        )

    return {
        "mode": "100_percent_offline_zero_leakage",
        "e164": e164,
        "masked": masked,
        "international": intl,
        "national_compact": national_compact,
        "bare_digits": bare_digits,
        "valid": valid,
        "possible": possible,
        "country_code": parsed.country_code,
        "region": region_code,
        "location": location,
        "original_carrier": orig_carrier,
        "line_type": num_type,
        "is_voip": is_voip,
        "timezones": timezones,
        "scoped_dorks": scoped_dorks,
        "pivot_links": pivot_links,
        "findings": findings,
    }


USERNAME_PLATFORMS = [
    {"name": "GitHub", "url": "https://api.github.com/users/{u}", "profile": "https://github.com/{u}", "mode": "status_200"},
    {"name": "GitLab", "url": "https://gitlab.com/api/v4/users?username={u}", "profile": "https://gitlab.com/{u}", "mode": "json_nonempty_list"},
    {"name": "HackerNews", "url": "https://hacker-news.firebaseio.com/v0/user/{u}.json", "profile": "https://news.ycombinator.com/user?id={u}", "mode": "json_not_null"},
    {"name": "Dev.to", "url": "https://dev.to/api/users/by_username?url={u}", "profile": "https://dev.to/{u}", "mode": "status_200"},
    {"name": "PyPI", "url": "https://pypi.org/user/{u}/", "profile": "https://pypi.org/user/{u}/", "mode": "status_200"},
    {"name": "npm", "url": "https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=1", "profile": "https://www.npmjs.com/~{u}", "mode": "npm_objects"},
    {"name": "Keybase", "url": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", "profile": "https://keybase.io/{u}", "mode": "keybase"},
    {"name": "DockerHub", "url": "https://hub.docker.com/v2/users/{u}/", "profile": "https://hub.docker.com/u/{u}", "mode": "status_200"},
    {"name": "Reddit", "url": "https://www.reddit.com/user/{u}/about.json", "profile": "https://www.reddit.com/user/{u}", "mode": "status_200"},
    {"name": "Medium", "url": "https://medium.com/@{u}", "profile": "https://medium.com/@{u}", "mode": "status_200"},
    {"name": "Linktree", "url": "https://linktr.ee/{u}", "profile": "https://linktr.ee/{u}", "mode": "status_200"},
]

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,40}$")


class UsernameFootprintCollector:
    """Polite, bounded public username footprint checker with unverified-lead attribution."""

    def __init__(self, cache: Optional[SingleFlightCache] = None):
        self.cache = cache or SingleFlightCache(default_ttl=900)

    async def discover(self, username: str) -> Dict[str, Any]:
        clean = (username or "").strip().lstrip("@")
        if not USERNAME_RE.match(clean):
            raise ValueError(f"Invalid username format: {username!r}")

        cache_key = f"uname:{clean.lower()}"

        async def _load() -> Dict[str, Any]:
            sem = asyncio.Semaphore(6)

            async def _probe(plat: Dict[str, str]) -> Dict[str, Any]:
                url = plat["url"].format(u=quote(clean))
                profile = plat["profile"].format(u=quote(clean))
                async with sem:
                    try:
                        async with httpx.AsyncClient(timeout=6.0, follow_redirects=True) as client:
                            resp = await client.get(url, headers={"User-Agent": "Oranfe/1.0"})
                            if resp.status_code == 429:
                                return {"platform": plat["name"], "status": "rate_limited", "profile_url": profile}
                            mode = plat["mode"]
                            found = False
                            if mode == "status_200":
                                found = resp.status_code == 200
                            elif mode == "json_nonempty_list":
                                found = resp.status_code == 200 and bool(resp.json())
                            elif mode == "json_not_null":
                                found = resp.status_code == 200 and resp.json() is not None
                            elif mode == "npm_objects":
                                found = resp.status_code == 200 and bool((resp.json() or {}).get("objects"))
                            elif mode == "keybase":
                                body = resp.json() if resp.status_code == 200 else {}
                                them = body.get("them") or []
                                found = bool(them and them[0] is not None)
                            return {
                                "platform": plat["name"],
                                "status": "found" if found else "not_found",
                                "profile_url": profile,
                            }
                    except Exception:
                        return {"platform": plat["name"], "status": "unavailable", "profile_url": profile}

            checks = await asyncio.gather(*[_probe(p) for p in USERNAME_PLATFORMS])
            found_profiles = [c for c in checks if c["status"] == "found"]
            findings: List[Dict[str, Any]] = []
            if found_profiles:
                findings.append(
                    {
                        "collector": "username_footprint",
                        "category": "footprint",
                        "severity": "medium" if len(found_profiles) >= 4 else "low",
                        "title": (
                            f"Username '{clean}' Matched on {len(found_profiles)} Public Platform(s) "
                            "(Unverified Leads — Corroborate Identity)"
                        ),
                        "entity_type": "username",
                        "normalized_value": clean,
                        "source_url": found_profiles[0]["profile_url"],
                        "confidence": "possible",
                        "evidence": {
                            "platforms_found": [p["platform"] for p in found_profiles],
                            "profiles": found_profiles,
                            "attribution_notice": "Username reuse across sites is an unverified lead until manually corroborated.",
                        },
                    }
                )
            return {
                "username": clean,
                "platforms_checked": len(checks),
                "matches_count": len(found_profiles),
                "matches": found_profiles,
                "all_checks": checks,
                "attribution_notice": "Treat username matches as unverified leads until corroborated.",
                "findings": findings,
            }

        data, hit = await self.cache.get_or_load(cache_key, _load, ttl=900)
        out = dict(data)
        out["cache_hit"] = hit
        return out


# --- Pure-Python File / Document / Image Metadata & Embedded Leak Forensics ---

def _detect_mime(filename: str, data: bytes) -> str:
    lower = (filename or "").lower()
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"PK\x03\x04"):
        if lower.endswith(".apk"):
            return "application/vnd.android.package-archive"
        if lower.endswith(".docx"):
            return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        if lower.endswith(".xlsx"):
            return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        if lower.endswith(".pptx"):
            return "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                if "AndroidManifest.xml" in zf.namelist():
                    return "application/vnd.android.package-archive"
        except Exception:
            pass
        return "application/zip"
    if lower.endswith((".txt", ".log", ".env", ".csv", ".json", ".yaml", ".yml", ".md", ".xml")):
        return "text/plain"
    return "application/octet-stream"


def _extract_ooxml_meta(data: bytes) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    extracted_text: List[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for member in ("docProps/core.xml", "docProps/app.xml"):
                if member in zf.namelist():
                    root = ET.fromstring(zf.read(member))
                    for elem in root.iter():
                        tag = elem.tag.split("}")[-1]
                        if elem.text and elem.text.strip():
                            meta[tag] = elem.text.strip()[:300]
            # Sample XML text for accidental secrets/PII inside Office docs
            for name in zf.namelist():
                if name.endswith(".xml") and any(
                    name.startswith(p) for p in ("word/", "xl/sharedStrings", "ppt/slides/")
                ):
                    raw_xml = zf.read(name)[:200_000].decode("utf-8", errors="ignore")
                    extracted_text.append(re.sub(r"<[^>]+>", " ", raw_xml))
    except Exception as exc:
        meta["parse_warning"] = str(exc)
    return {"metadata": meta, "text": "\n".join(extracted_text)}


def _extract_pdf_meta(data: bytes) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    text_sample = data[:400_000].decode("latin-1", errors="ignore")
    for field in ("Author", "Creator", "Producer", "Title", "Subject", "CreationDate", "ModDate"):
        m = re.search(rf"/{field}\s*\(([^)]{{1,200}})\)", text_sample)
        if m:
            meta[field] = m.group(1).strip()
    xmp_creator = re.search(r"<dc:creator[^>]*>.*?<rdf:li[^>]*>([^<]+)</rdf:li>", text_sample, re.S)
    if xmp_creator:
        meta["xmp_creator"] = xmp_creator.group(1).strip()
    return {"metadata": meta, "text": text_sample}


def _extract_png_meta(data: bytes) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    pos = 8
    while pos + 8 <= len(data):
        length, chunk_type = struct.unpack(">I4s", data[pos:pos + 8])
        chunk_data = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if chunk_type == b"tEXt" and b"\x00" in chunk_data:
            k, _, v = chunk_data.partition(b"\x00")
            meta[k.decode("latin-1", errors="ignore")] = v.decode("latin-1", errors="ignore")[:300]
        elif chunk_type == b"zTXt" and b"\x00" in chunk_data:
            k, _, rest = chunk_data.partition(b"\x00")
            if len(rest) > 1:
                try:
                    val = zlib.decompress(rest[1:]).decode("utf-8", errors="ignore")
                    meta[k.decode("latin-1", errors="ignore")] = val[:300]
                except Exception:
                    pass
        elif chunk_type == b"iTXt" and b"\x00" in chunk_data:
            k, _, rest = chunk_data.partition(b"\x00")
            meta[k.decode("latin-1", errors="ignore")] = rest.decode("utf-8", errors="ignore")[:300]
        elif chunk_type == b"IEND":
            break
    return {"metadata": meta, "text": " ".join(str(v) for v in meta.values())}


APK_CRITICAL_PERMISSIONS = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Reads screen contents, PINs/OTPs, and performs hidden taps (banking trojan abuse)",
    "android.permission.RECEIVE_SMS": "Intercepts incoming bank & WhatsApp SMS OTPs",
    "android.permission.READ_SMS": "Reads existing SMS inbox & verification messages",
    "android.permission.SEND_SMS": "Sends silent SMS messages without user awareness",
    "android.permission.SYSTEM_ALERT_WINDOW": "Draws fake login/PIN overlay screens over banking apps",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Downloads & installs second-stage malware APKs",
    "android.permission.BIND_DEVICE_ADMIN": "Prevents victims from uninstalling the rogue app",
    "android.permission.CALL_PHONE": "Can silently dial USSD call-forwarding or transfer codes",
    "android.permission.PROCESS_OUTGOING_CALLS": "Intercepts or redirects outgoing calls",
    "android.permission.READ_CALL_LOG": "Reads call history & caller metadata",
}

APK_SENSITIVE_PERMISSIONS = {
    "android.permission.READ_CONTACTS": "Harvests full phonebook (commonly abused by predatory loan apps)",
    "android.permission.ACCESS_FINE_LOCATION": "Tracks precise GPS location",
    "android.permission.RECORD_AUDIO": "Records microphone audio",
    "android.permission.CAMERA": "Accesses device camera",
    "android.permission.QUERY_ALL_PACKAGES": "Enumerates installed banking and fintech apps",
    "android.permission.READ_EXTERNAL_STORAGE": "Reads files and screenshots from shared storage",
    "android.permission.READ_MEDIA_IMAGES": "Reads photos and banking screenshots from gallery",
}


def _parse_axml_string_pool(raw: bytes) -> List[str]:
    """Extract strings from an Android Binary XML (AXML) StringPool chunk (UTF-8 & UTF-16LE)."""
    strings: List[str] = []
    if len(raw) < 36:
        return strings
    # Find ResStringPool_header (chunk type 0x0001) typically starting at byte offset 8
    pos = 8
    if struct.unpack_from("<H", raw, 0)[0] != 0x0003:
        return strings
    while pos + 28 <= len(raw):
        ctype, hdr_size, chunk_size = struct.unpack_from("<HHI", raw, pos)
        if chunk_size <= 0 or pos + chunk_size > len(raw):
            break
        if ctype == 0x0001:
            str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
                "<IIIII", raw, pos + 8
            )
            is_utf8 = bool(flags & 0x00000100)
            offsets_base = pos + hdr_size
            pool_base = pos + strings_start
            for i in range(min(str_count, 4096)):
                if offsets_base + (i + 1) * 4 > len(raw):
                    break
                off = struct.unpack_from("<I", raw, offsets_base + i * 4)[0]
                spos = pool_base + off
                if spos >= pos + chunk_size:
                    continue
                try:
                    if is_utf8:
                        # UTF-8 length encoding: 1-2 bytes char len, then 1-2 bytes byte len
                        if spos >= len(raw):
                            continue
                        b0 = raw[spos]
                        spos += 2 if (b0 & 0x80) else 1
                        if spos >= len(raw):
                            continue
                        bl = raw[spos]
                        if bl & 0x80:
                            if spos + 1 >= len(raw):
                                continue
                            byte_len = ((bl & 0x7F) << 8) | raw[spos + 1]
                            spos += 2
                        else:
                            byte_len = bl
                            spos += 1
                        val = raw[spos:spos + min(byte_len, 512)].decode("utf-8", errors="ignore")
                    else:
                        if spos + 2 > len(raw):
                            continue
                        u16_len = struct.unpack_from("<H", raw, spos)[0]
                        if u16_len & 0x8000:
                            if spos + 4 > len(raw):
                                continue
                            u16_len = ((u16_len & 0x7FFF) << 16) | struct.unpack_from("<H", raw, spos + 2)[0]
                            spos += 4
                        else:
                            spos += 2
                        val = raw[spos:spos + min(u16_len * 2, 1024)].decode("utf-16le", errors="ignore")
                    if val:
                        strings.append(val)
                except Exception:
                    continue
            break
        pos += chunk_size
    return strings


def _extract_apk_meta(data: bytes) -> Dict[str, Any]:
    """Pure-Python Android APK manifest, permission & certificate forensic extractor."""
    meta: Dict[str, Any] = {
        "permissions": [],
        "critical_permissions": [],
        "sensitive_permissions": [],
        "signing_certs": [],
        "has_classes_dex": False,
        "entry_count": 0,
    }
    text_parts: List[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            meta["entry_count"] = len(names)
            meta["has_classes_dex"] = any(n == "classes.dex" or re.match(r"^classes\d+\.dex$", n) for n in names)
            meta["signing_certs"] = [
                n for n in names if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
            ][:5]
            if "AndroidManifest.xml" in names:
                raw_manifest = zf.read("AndroidManifest.xml")[:512_000]
                pool = _parse_axml_string_pool(raw_manifest)
                # Fallback for plain/uncompiled XML or binary regex extraction
                if not pool:
                    utf8_txt = raw_manifest.decode("utf-8", errors="ignore")
                    utf16_txt = raw_manifest.decode("utf-16le", errors="ignore")
                    pool = re.findall(r"android\.permission\.[A-Z0-9_]+|https?://[^\s'\"<>]{6,160}", utf8_txt + "\n" + utf16_txt)
                perms = sorted({s for s in pool if s.startswith("android.permission.")})
                if any("AccessibilityService" in s or "BIND_ACCESSIBILITY_SERVICE" in s for s in pool):
                    if "android.permission.BIND_ACCESSIBILITY_SERVICE" not in perms:
                        perms.append("android.permission.BIND_ACCESSIBILITY_SERVICE")
                        perms.sort()
                meta["permissions"] = perms[:80]
                meta["critical_permissions"] = [p for p in perms if p in APK_CRITICAL_PERMISSIONS]
                meta["sensitive_permissions"] = [p for p in perms if p in APK_SENSITIVE_PERMISSIONS]
                pkg_candidates = [
                    s for s in pool
                    if re.match(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,5}$", s)
                    and not s.startswith(("android.", "java.", "javax.", "kotlin.", "com.google.android."))
                ]
                if pkg_candidates:
                    meta["package_hints"] = sorted(set(pkg_candidates))[:5]
                text_parts.extend(pool[:400])
    except Exception as exc:
        meta["parse_warning"] = str(exc)
    return {"metadata": meta, "text": "\n".join(text_parts)}


def _extract_jpeg_exif(data: bytes) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    pos = 2
    exif_tags = {
        0x010F: "CameraMake",
        0x0110: "CameraModel",
        0x0131: "Software",
        0x0132: "DateTime",
        0x013B: "Artist",
        0x8825: "GPSInfoIFDPointer",
    }
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker == 0xD9 or marker == 0xDA:
            break
        seg_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        seg = data[pos + 4:pos + 2 + seg_len]
        pos += 2 + seg_len
        if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            tiff = seg[6:]
            if len(tiff) < 8:
                continue
            endian = "<" if tiff[:2] == b"II" else ">" if tiff[:2] == b"MM" else None
            if not endian:
                continue
            ifd_off = struct.unpack(endian + "I", tiff[4:8])[0]
            if ifd_off + 2 > len(tiff):
                continue
            count = struct.unpack(endian + "H", tiff[ifd_off:ifd_off + 2])[0]
            for i in range(min(count, 64)):
                ent_off = ifd_off + 2 + i * 12
                if ent_off + 12 > len(tiff):
                    break
                tag, typ, cnt, val_off = struct.unpack(endian + "HHII", tiff[ent_off:ent_off + 12])
                if tag == 0x8825:
                    meta["GPS_EXIF_Present"] = True
                elif tag in exif_tags and typ == 2 and cnt > 0:
                    if cnt <= 4:
                        raw_str = tiff[ent_off + 8:ent_off + 8 + cnt]
                    else:
                        raw_str = tiff[val_off:val_off + min(cnt, 200)]
                    val = raw_str.rstrip(b"\x00").decode("utf-8", errors="ignore").strip()
                    if val:
                        meta[exif_tags[tag]] = val
    return {"metadata": meta, "text": " ".join(str(v) for v in meta.values())}


def analyze_file_metadata(filename: str, data: bytes, *, redact: bool = True) -> Dict[str, Any]:
    """
    Pure-Python forensic file analyzer: computes MD5/SHA1/SHA256, extracts EXIF/PDF/OOXML/PNG metadata,
    flags GPS / author / internal software leaks, and scans embedded text for PII & secrets.
    """
    if len(data) > 10 * 1024 * 1024:
        raise ValueError("File exceeds 10 MB maximum analysis limit.")

    mime = _detect_mime(filename, data)
    hashes = {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }

    extracted: Dict[str, Any] = {"metadata": {}, "text": ""}
    if mime == "application/vnd.android.package-archive":
        extracted = _extract_apk_meta(data)
    elif "openxmlformats" in mime:
        extracted = _extract_ooxml_meta(data)
    elif mime == "application/pdf":
        extracted = _extract_pdf_meta(data)
    elif mime == "image/png":
        extracted = _extract_png_meta(data)
    elif mime == "image/jpeg":
        extracted = _extract_jpeg_exif(data)
    elif mime.startswith("text/") or len(data) <= 512_000:
        extracted = {"metadata": {}, "text": data.decode("utf-8", errors="ignore")}

    meta = extracted["metadata"]
    exposure = scan_text_for_exposure(extracted["text"], redact=redact)
    findings = list(exposure["findings"])

    if mime == "application/vnd.android.package-archive":
        crit_perms = list(meta.get("critical_permissions") or [])
        sens_perms = list(meta.get("sensitive_permissions") or [])
        has_acc = "android.permission.BIND_ACCESSIBILITY_SERVICE" in crit_perms
        has_sms_or_overlay = any(
            p in crit_perms
            for p in (
                "android.permission.RECEIVE_SMS",
                "android.permission.READ_SMS",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
            )
        )
        if (has_acc and has_sms_or_overlay) or len(crit_perms) >= 3:
            findings.append(
                {
                    "collector": "apk_permission_analyser",
                    "category": "apk_malware",
                    "severity": "critical",
                    "title": f"High-Risk Android Banking-Trojan Permission Profile in {filename} ({len(crit_perms)} critical permission(s))",
                    "entity_type": "apk",
                    "normalized_value": filename,
                    "confidence": "verified",
                    "evidence": {
                        "sha256": hashes["sha256"],
                        "critical_permissions": [p.replace("android.permission.", "") for p in crit_perms],
                        "sensitive_permissions": [p.replace("android.permission.", "") for p in sens_perms],
                        "package_hints": meta.get("package_hints") or [],
                        "signing_certs": meta.get("signing_certs") or [],
                        "details": "; ".join(APK_CRITICAL_PERMISSIONS[p] for p in crit_perms[:4]),
                    },
                }
            )
        elif crit_perms:
            findings.append(
                {
                    "collector": "apk_permission_analyser",
                    "category": "apk_malware",
                    "severity": "high",
                    "title": f"Dangerous Android Permissions Requested by {filename}: {', '.join(p.replace('android.permission.', '') for p in crit_perms[:4])}",
                    "entity_type": "apk",
                    "normalized_value": filename,
                    "confidence": "verified",
                    "evidence": {
                        "sha256": hashes["sha256"],
                        "critical_permissions": [p.replace("android.permission.", "") for p in crit_perms],
                        "sensitive_permissions": [p.replace("android.permission.", "") for p in sens_perms],
                        "package_hints": meta.get("package_hints") or [],
                    },
                }
            )
        elif "android.permission.READ_CONTACTS" in sens_perms and len(sens_perms) >= 2:
            findings.append(
                {
                    "collector": "apk_permission_analyser",
                    "category": "apk_malware",
                    "severity": "medium",
                    "title": f"Intrusive Privacy / Contact-Harvesting Permissions in {filename} ({len(sens_perms)} sensitive permission(s))",
                    "entity_type": "apk",
                    "normalized_value": filename,
                    "confidence": "verified",
                    "evidence": {
                        "sha256": hashes["sha256"],
                        "sensitive_permissions": [p.replace("android.permission.", "") for p in sens_perms],
                        "package_hints": meta.get("package_hints") or [],
                    },
                }
            )
        else:
            findings.append(
                {
                    "collector": "apk_permission_analyser",
                    "category": "apk_malware",
                    "severity": "info",
                    "title": f"Android APK Manifest Inspected: {filename} ({len(meta.get('permissions') or [])} permission(s), no high-risk banking-trojan permissions)",
                    "entity_type": "apk",
                    "normalized_value": filename,
                    "confidence": "verified",
                    "evidence": {
                        "sha256": hashes["sha256"],
                        "package_hints": meta.get("package_hints") or [],
                        "signing_certs": meta.get("signing_certs") or [],
                        "has_classes_dex": meta.get("has_classes_dex"),
                    },
                }
            )

    if meta.get("GPS_EXIF_Present"):
        findings.append(
            {
                "collector": "file_metadata_forensics",
                "category": "metadata_leak",
                "severity": "high",
                "title": f"Embedded GPS Coordinates Detected in EXIF of {filename}",
                "entity_type": "file",
                "normalized_value": filename,
                "confidence": "verified",
                "evidence": {"sha256": hashes["sha256"], "metadata": meta},
            }
        )

    identity_fields = {
        k: meta[k]
        for k in ("creator", "lastModifiedBy", "Author", "Artist", "Company", "xmp_creator")
        if k in meta
    }
    if identity_fields:
        findings.append(
            {
                "collector": "file_metadata_forensics",
                "category": "metadata_leak",
                "severity": "medium",
                "title": f"Author / Identity Metadata Leaked in {filename}",
                "entity_type": "file",
                "normalized_value": filename,
                "confidence": "verified",
                "evidence": {"identity_fields": identity_fields, "sha256": hashes["sha256"]},
            }
        )

    return {
        "filename": filename,
        "size_bytes": len(data),
        "mime_type": mime,
        "hashes": hashes,
        "metadata": meta,
        "exposure": {
            "total_matches": exposure["total_matches"],
            "risk_score": exposure["risk_score"],
            "leak_indicators": exposure["leak_indicators"],
            "pii_indicators": exposure["pii_indicators"],
        },
        "findings": findings,
    }
