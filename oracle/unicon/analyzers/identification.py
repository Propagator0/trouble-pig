"""File identification analyzer.

Determines the *real* nature of the input rather than trusting the
extension. Produces:

  - MIME type (best-effort, using `mimetypes` + magic inspection)
  - File signature / magic bytes
  - Extension vs. detected-type discrepancy
  - Basic file identity (size, path, mtime)

We deliberately do not shell out to `file(1)` so the tool works on
systems without it, but we do support the same magic semantics via
the `signatures.py` module.
"""

from __future__ import annotations

import mimetypes
import os
import re
from pathlib import Path
from typing import Any

from ..core.models import Confidence, DetectionLevel, Finding, Severity
from ..parsers.ico import looks_like_ico


URL_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s\"'<>]+")


def identify(path: str | Path, data: bytes) -> tuple[dict[str, Any], list[Finding]]:
    p = Path(path)
    findings: list[Finding] = []

    size = len(data)
    magic = data[:16] if data else b""
    ext = p.suffix.lower()

    # Guess MIME from extension first
    mime_ext, _ = mimetypes.guess_type(str(p))
    if mime_ext is None:
        mime_ext = "application/octet-stream"

    # Detected type via magic
    detected = detect_type(data)
    mime_detected = detected["mime"]

    identity = {
        "path": str(p),
        "name": p.name,
        "extension": ext,
        "size": size,
        "size_human": _human_size(size),
        "magic_hex": magic.hex(" "),
        "mime_by_extension": mime_ext,
        "mime_detected": mime_detected,
        "detected_type": detected["kind"],
        "detected_description": detected["description"],
        "is_ico_container": looks_like_ico(data),
        "mtime": "",
        "ctime": "",
    }

    try:
        st = p.stat()
        import datetime
        identity["mtime"] = datetime.datetime.fromtimestamp(
            st.st_mtime, tz=datetime.timezone.utc).isoformat()
        identity["ctime"] = datetime.datetime.fromtimestamp(
            st.st_ctime, tz=datetime.timezone.utc).isoformat()
    except OSError:
        pass

    # Discrepancy finding
    if ext and detected["kind"] != "unknown":
        expected_kinds = _extension_expected_kinds(ext)
        if expected_kinds and detected["kind"] not in expected_kinds:
            findings.append(Finding(
                analyzer="identification",
                finding_type="extension_mismatch",
                description=(
                    f"File extension '{ext}' suggests {expected_kinds} but magic "
                    f"bytes indicate {detected['kind']} ({detected['description']}). "
                    f"Extension mismatch is a common obfuscation tactic."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                detection=DetectionLevel.DETECTED,
                evidence=[f"extension={ext}", f"detected={detected['kind']}",
                          f"magic={magic.hex(' ')}"],
                recommendation=(
                    "Rename or quarantine the file; treat its content type as "
                    f"{mime_detected}, not {mime_ext}."
                ),
                tags=["mismatch", "obfuscation"],
            ))

    if detected["kind"] == "unknown" and ext in (".ico", ".cur"):
        findings.append(Finding(
            analyzer="identification",
            finding_type="unrecognized_magic_for_icon_extension",
            description=(
                f"File carries the '{ext}' extension but its magic bytes do not "
                f"match any known icon/container signature. May be a mislabeled "
                f"file, a corrupted icon, or a deliberately obfuscated payload."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            detection=DetectionLevel.SUSPICIOUS,
            evidence=[f"magic={magic.hex(' ')}"],
            recommendation="Inspect raw bytes; do not render or open with icon tooling.",
            tags=["magic", "mismatch"],
        ))

    return identity, findings


def detect_type(data: bytes) -> dict[str, str]:
    if not data:
        return {"kind": "empty", "mime": "application/x-empty", "description": "Empty file"}
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return {"kind": "png", "mime": "image/png", "description": "PNG image"}
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return {"kind": "gif", "mime": "image/gif", "description": "GIF image"}
    if data.startswith(b"\xFF\xD8\xFF"):
        return {"kind": "jpeg", "mime": "image/jpeg", "description": "JPEG image"}
    if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] in (b"WEBP", b"WAVE"):
        if data[8:12] == b"WEBP":
            return {"kind": "webp", "mime": "image/webp", "description": "WebP image"}
        return {"kind": "wav", "mime": "audio/wav", "description": "RIFF WAV"}
    if data.startswith(b"BM"):
        return {"kind": "bmp", "mime": "image/bmp", "description": "BMP image"}
    if data.startswith(b"\x00\x00\x01\x00") or data.startswith(b"\x00\x00\x02\x00"):
        return {"kind": "ico", "mime": "image/x-icon", "description": "ICO/CUR container"}
    if data.startswith(b"\x1f\x8b"):
        return {"kind": "gzip", "mime": "application/gzip", "description": "GZIP archive"}
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06") or data.startswith(b"PK\x07\x08"):
        return {"kind": "zip", "mime": "application/zip", "description": "ZIP archive"}
    if data.startswith(b"Rar!\x1a\x07"):
        return {"kind": "rar", "mime": "application/vnd.rar", "description": "RAR archive"}
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return {"kind": "7z", "mime": "application/x-7z-compressed", "description": "7-Zip archive"}
    if data.startswith(b"MZ"):
        return {"kind": "pe", "mime": "application/x-msdownload", "description": "PE/COFF executable"}
    if data.startswith(b"\x7fELF"):
        return {"kind": "elf", "mime": "application/x-elf", "description": "ELF executable"}
    if data.startswith(b"%PDF"):
        return {"kind": "pdf", "mime": "application/pdf", "description": "PDF document"}
    if data.startswith(b"SQLite format 3\x00"):
        return {"kind": "sqlite", "mime": "application/vnd.sqlite3", "description": "SQLite database"}
    if data.startswith(b"<!DOCTYPE") or data.startswith(b"<html") or data.startswith(b"<HTML"):
        return {"kind": "html", "mime": "text/html", "description": "HTML document"}
    if data.startswith(b"<?xml"):
        return {"kind": "xml", "mime": "application/xml", "description": "XML document"}
    if data.startswith(b"{") or data.startswith(b"["):
        return {"kind": "json", "mime": "application/json", "description": "JSON document (heuristic)"}
    return {"kind": "unknown", "mime": "application/octet-stream", "description": "Unknown / unrecognized"}


def _extension_expected_kinds(ext: str) -> set[str]:
    return {
        ".ico": {"ico", "png", "bmp"},   # many .ico files are actually renamed PNG/BMP
        ".cur": {"ico"},
        ".png": {"png"},
        ".jpg": {"jpeg"},
        ".jpeg": {"jpeg"},
        ".gif": {"gif"},
        ".bmp": {"bmp"},
        ".webp": {"webp"},
        ".svg": {"xml", "html"},
    }.get(ext, set())


def _human_size(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} TiB"
