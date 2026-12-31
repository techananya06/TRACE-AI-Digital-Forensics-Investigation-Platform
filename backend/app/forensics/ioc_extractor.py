"""Indicator of Compromise (IOC) extractor with noise filtering."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b")
URL_RE = re.compile(r"https?://[a-zA-Z0-9.-]+(?::\d{1,5})?(?:/[^\s\"'<>)]*)?", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|tk|ml|ga|cf|info|biz|onion|gov|edu|co|uk|de|in|zip|mov|pw|cc|su|local|corp)\b",
    re.IGNORECASE,
)
SUSPICIOUS_FILENAME_RE = re.compile(
    r"\b[a-zA-Z0-9_.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|scr|pif|jar|sh|elf|dmp|locked|encrypted)\b",
    re.IGNORECASE,
)

BENIGN_DOMAINS = {
    "w3.org", "schemas.openxmlformats.org", "schemas.microsoft.com",
    "purl.org", "adobe.com", "ns.adobe.com", "www.w3.org", "xml.org",
    "example.com", "localhost.localdomain",
}


def _classify_ip(ip_str: str) -> tuple[str, str]:
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback or ip.is_unspecified or ip.is_link_local:
            return "benign", "low"
        if ip.is_private:
            return "unknown", "low"
        return "suspicious", "medium"
    except ValueError:
        return "unknown", "low"


def extract_iocs_from_text(text: str, max_per_type: int = 40) -> list[dict[str, Any]]:
    if not text:
        return []
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def add(value: str, ioc_type: str, classification: str = "suspicious", threat_level: str = "medium", context: str = ""):
        key = (value.strip(), ioc_type)
        if not key[0] or key in found:
            return
        type_count = sum(1 for (_, t) in found if t == ioc_type)
        if type_count >= max_per_type:
            return
        found[key] = {
            "value": key[0][:500],
            "ioc_type": ioc_type,
            "classification": classification,
            "threat_level": threat_level,
            "context": context[:220],
        }

    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:")
        lower = url.lower()
        if any(bd in lower for bd in BENIGN_DOMAINS):
            continue
        is_suspicious = any(k in lower for k in (".xyz", ".top", ".tk", ".ru", "/login", "/verify", "/payload", "/gate", "update", "powershell", ".ps1", ".exe"))
        add(url, "url", "suspicious" if is_suspicious else "unknown", "high" if is_suspicious else "low", "Extracted URL")

    for m in EMAIL_RE.finditer(text):
        email = m.group(0).lower()
        if email.endswith(".png") or email.endswith(".jpg"):
            continue
        add(email, "email", "unknown", "low", "Extracted email address")

    for m in IPV4_RE.finditer(text):
        ip_str = m.group(0)
        if ip_str.startswith("0.") or ip_str == "255.255.255.255":
            continue
        cls, lvl = _classify_ip(ip_str)
        add(ip_str, "ipv4", cls, lvl, "Extracted IPv4 address")

    for m in IPV6_RE.finditer(text):
        ip_str = m.group(0)
        cls, lvl = _classify_ip(ip_str)
        add(ip_str, "ipv6", cls, lvl, "Extracted IPv6 address")

    for m in DOMAIN_RE.finditer(text):
        dom = m.group(0).lower().strip(".")
        if dom in BENIGN_DOMAINS or any(dom.endswith("." + b) for b in BENIGN_DOMAINS):
            continue
        if any(t in dom for t in (".xyz", ".top", ".tk", ".ru", ".onion", ".pw", "c2", "exfil", "phish", "secure-login", "verify-")):
            add(dom, "domain", "suspicious", "high", "Extracted suspicious domain")
        else:
            add(dom, "domain", "unknown", "low", "Extracted domain")

    for m in SHA256_RE.finditer(text):
        val = m.group(0).lower()
        if len(set(val)) <= 2:
            continue
        add(val, "sha256", "unknown", "medium", "Extracted SHA-256 digest")

    sha_prefixes = {v[:32] for (v, t) in found if t == "sha256"}
    for m in MD5_RE.finditer(text):
        val = m.group(0).lower()
        if len(set(val)) <= 2 or val in sha_prefixes:
            continue
        add(val, "md5", "unknown", "low", "Extracted MD5 digest")

    for m in SUSPICIOUS_FILENAME_RE.finditer(text):
        fname = m.group(0)
        if len(fname) > 4:
            is_high = any(fname.lower().endswith(ext) for ext in (".ps1", ".hta", ".vbs", ".locked", ".encrypted", ".dmp", ".scr"))
            add(fname, "filename", "suspicious" if is_high else "unknown", "high" if is_high else "medium", "Referenced executable/script/artifact filename")

    return list(found.values())
