"""String extraction and classification.

We extract printable ASCII strings (length >= cfg.min_string_length), then
classify each into one or more categories:

  - URLs (http://, https://, ftp://, etc.)
  - Bare domains (foo.example.com)
  - IPv4 / IPv6 addresses
  - Email addresses
  - File paths (Windows + POSIX)
  - Registry keys (HKLM..., HKCU...)
  - Shell commands (sh/cmd)
  - PowerShell constructs (powershell, -enc, IEX, Invoke-)
  - JavaScript identifiers / constructs (eval, document, function)
  - Base64-like material
  - Long high-entropy strings (potential encoded payloads)
  - Suspicious keywords (downloader, exec, system, etc.)

Each match is reported with its offset and a short context snippet so the
analyst can trace the source.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable

from ..config import Config
from ..core.models import Confidence, DetectionLevel, Finding, Severity
from ..analyzers.entropy import char_entropy


URL_RE = re.compile(rb"[A-Za-z][A-Za-z0-9+.\-]*://[^\s\"'<>]{4,}")
DOMAIN_RE = re.compile(rb"\b([a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}(?=[\s/\"'<>]|$)")
IPV4_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(rb"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
WIN_PATH_RE = re.compile(rb"[A-Za-z]:\\[A-Za-z0-9_\-\\\.\s]+\.[A-Za-z0-9]{1,8}")
POSIX_PATH_RE = re.compile(rb"(?:/[A-Za-z0-9_\-\.]+){2,}")
REGKEY_RE = re.compile(rb"HK(?:LM|CU|CR|U|CC)\\[A-Za-z0-9_\-\\\. ]+")
POWERSHELL_RE = re.compile(rb"(?i:powershell|Invoke-[A-Za-z]+|IEX|^-enc\b|-EncodedCommand|DownloadString|Net\.WebClient|System\.Reflection)")
SHELL_RE = re.compile(rb"(?i:/bin/(?:ba)?sh|/bin/bash|cmd\.exe|/usr/bin/(?:env|python|perl))")
JS_RE = re.compile(rb"(?:eval\(|Function\(|document\.|window\.|XMLHttpRequest|fetch\(|navigator\.|localStorage|\.cookie|WebSocket|importScripts?)")
BASE64_RE = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}")
BASE64URL_RE = re.compile(rb"[A-Za-z0-9_\-]{40,}")
HEX_RE = re.compile(rb"(?:[0-9a-fA-F]{2}\s?){20,}")


SUSPICIOUS_KEYWORDS = [
    b"download", b"payload", b"exec", b"system", b"cmd", b"shell",
    b"reverse", b"backdoor", b"malware", b"rootkit", b"keylog",
    b"base64", b"fromCharCode", b"powershell", b"wscript", b"cscript",
    b"regsvr32", b"mshta", b"rundll32", b"certutil", b"bitsadmin",
]

# Long-string entropy threshold derived from config (bits/char). Printable
# ASCII text is typically < 4.5 bits/char. Random base64 is ~6.0 bits/char.


@dataclass
class StringHit:
    offset: int
    text: str
    length: int
    categories: list[str]


def _ascii_strings(data: bytes, min_len: int) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    start: int | None = None
    for i, b in enumerate(data):
        if 32 <= b < 127 or b in (9, 10, 13):
            if start is None:
                start = i
        else:
            if start is not None and i - start >= min_len:
                out.append((start, data[start:i]))
            start = None
    if start is not None and len(data) - start >= min_len:
        out.append((start, data[start:]))
    return out


def _utf16le_strings(data: bytes, min_len: int) -> list[tuple[int, bytes]]:
    """Best-effort UTF-16LE printable extraction. Catches PowerShell-style
    wide strings that would otherwise be invisible to the ASCII scan."""
    out: list[tuple[int, bytes]] = []
    n = len(data)
    i = 0
    while i + 1 < n:
        if data[i + 1] == 0 and (32 <= data[i] < 127):
            start = i
            buf = bytearray()
            while i + 1 < n and data[i + 1] == 0 and (32 <= data[i] < 127):
                buf.append(data[i])
                i += 2
            if len(buf) >= min_len:
                out.append((start, bytes(buf)))
            continue
        i += 1
    return out


def _categorize(s: bytes) -> list[str]:
    cats: list[str] = []
    if URL_RE.search(s):
        cats.append("url")
    if EMAIL_RE.search(s):
        cats.append("email")
    if IPV4_RE.search(s):
        cats.append("ipv4")
    if IPV6_RE.search(s):
        cats.append("ipv6")
    if DOMAIN_RE.search(s) and not EMAIL_RE.search(s):
        cats.append("domain")
    if WIN_PATH_RE.search(s):
        cats.append("win_path")
    if POSIX_PATH_RE.search(s):
        cats.append("posix_path")
    if REGKEY_RE.search(s):
        cats.append("registry")
    if POWERSHELL_RE.search(s):
        cats.append("powershell")
    if SHELL_RE.search(s):
        cats.append("shell")
    if JS_RE.search(s):
        cats.append("javascript")
    if BASE64_RE.fullmatch(s) or (BASE64_RE.search(s) and len(s) >= 40):
        cats.append("base64")
    if HEX_RE.search(s):
        cats.append("hex_blob")
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in s.lower():
            cats.append("suspicious_keyword")
            break
    ent = char_entropy(s.decode("latin-1", errors="ignore"))
    if ent >= 5.5 and len(s) >= 40:
        cats.append("high_entropy_string")
    return cats


def analyze(data: bytes, cfg: Config) -> tuple[dict, list[Finding]]:
    findings: list[Finding] = []
    min_len = cfg.min_string_length

    ascii_strs = _ascii_strings(data, min_len)
    utf16_strs = _utf16le_strings(data, min_len)

    hits: list[StringHit] = []
    for off, s in ascii_strs:
        cats = _categorize(s)
        if not cats and len(s) < 16:
            continue  # don't catalogue every short string
        hits.append(StringHit(off, s.decode("latin-1", errors="replace"), len(s), cats))
    for off, s in utf16_strs:
        cats = _categorize(s)
        if not cats:
            continue
        hits.append(StringHit(off, s.decode("latin-1", errors="replace"), len(s), ["utf16le"] + cats))

    # Categorize and surface suspicious hits as findings (cap output)
    by_cat: dict[str, list[StringHit]] = {}
    for h in hits:
        for c in h.categories:
            by_cat.setdefault(c, []).append(h)

    cap = cfg.max_strings_reported

    suspicious_cats = {"url", "email", "ipv4", "ipv6", "powershell", "shell",
                       "javascript", "registry", "base64", "hex_blob",
                       "suspicious_keyword", "high_entropy_string",
                       "win_path", "posix_path"}
    # sorted(): set order varies per process (PYTHONHASHSEED), findings must not
    for cat in sorted(suspicious_cats):
        bucket = by_cat.get(cat, [])[:cap]
        if not bucket:
            continue
        sev = _severity_for(cat)
        sample = "; ".join(f"0x{h.offset:X}: {h.text[:80]!r}" for h in bucket[:5])
        findings.append(Finding(
            analyzer="strings",
            finding_type=f"{cat}_strings",
            description=(
                f"Found {len(by_cat.get(cat, []))} {cat.replace('_', ' ')} strings. "
                f"Top samples (truncated): {sample}"
            ),
            severity=sev,
            confidence=Confidence.MEDIUM if cat in {"base64", "hex_blob", "high_entropy_string"} else Confidence.HIGH,
            detection=DetectionLevel.SUSPICIOUS if cat in {"powershell", "shell", "javascript"} else DetectionLevel.DETECTED,
            evidence=[f"count={len(by_cat.get(cat, []))}", sample],
            recommendation="Trace each hit's offset; extract the surrounding context to determine intent.",
            tags=["strings", cat],
        ))

    summary = {
        "total_strings": len(hits),
        "ascii_strings": len(ascii_strs),
        "utf16le_strings": len(utf16_strs),
        "by_category": {c: len(v) for c, v in by_cat.items()},
        "samples": {
            c: [{"offset": h.offset, "text": h.text[:200], "length": h.length}
                for h in v[:20]]
            for c, v in by_cat.items()
        },
    }
    return summary, findings


def _severity_for(cat: str) -> Severity:
    return {
        "powershell": Severity.HIGH,
        "shell": Severity.HIGH,
        "javascript": Severity.MEDIUM,
        "url": Severity.MEDIUM,
        "ipv4": Severity.LOW,
        "ipv6": Severity.LOW,
        "email": Severity.LOW,
        "base64": Severity.MEDIUM,
        "hex_blob": Severity.MEDIUM,
        "high_entropy_string": Severity.MEDIUM,
        "suspicious_keyword": Severity.MEDIUM,
        "registry": Severity.MEDIUM,
        "win_path": Severity.LOW,
        "posix_path": Severity.LOW,
        "domain": Severity.LOW,
    }.get(cat, Severity.INFORMATIONAL)
