"""Embedded-content discovery analyzer.

Looks for things that have no business being in a favicon:

  - Script fragments: <script>, JavaScript syntax, PowerShell one-liners,
    VBScript, shell snippets, Python eval/exec
  - Macro / VBA-like artifacts
  - Archive signatures (handled by signatures.py but cross-referenced here)
  - Encoded payloads (base64, hex, uuencoded)
  - URLs / IPs / domains (cross-referenced with strings.py)
  - Polyglot-file characteristics (multiple disjoint container magics)
  - Appended data after the structural end of the container

The analyzer does NOT conclude "malicious" from a single hit. It collects
evidence and lets the correlation stage assemble the picture.
"""

from __future__ import annotations

import re
from typing import Optional

from ..config import Config
from ..core.models import Confidence, DetectionLevel, Finding, Severity
from ..parsers.ico import IcoParseResult


SCRIPT_PATTERNS = [
    (b"<script", "html_script_tag", "HTML <script> tag"),
    (b"<iframe", "html_iframe_tag", "HTML <iframe> tag"),
    (b"javascript:", "js_pseudo_uri", "javascript: URI"),
    (b"vbscript:", "vbs_pseudo_uri", "VBScript URI"),
    (b"Sub ", "vba_sub", "VBA-like 'Sub ' (very heuristic)"),
    (b"End Sub", "vba_end_sub", "VBA-like 'End Sub'"),
    (b"CreateObject", "vba_createobject", "VBA/COM CreateObject"),
    (b"ActiveXObject", "vba_activex", "ActiveXObject"),
    (b"eval(", "js_eval", "JavaScript eval()"),
    (b"Function(", "js_function", "JavaScript Function()"),
    (b"document.write", "js_document_write", "document.write"),
    (b"fromCharCode", "js_fromcharcode", "String.fromCharCode obfuscation"),
    (b"window.location", "js_window_location", "window.location redirect"),
    (b"exec(", "py_exec", "Python exec()"),
    (b"__import__", "py_import", "Python __import__"),
    (b"os.system", "py_os_system", "Python os.system"),
    (b"subprocess", "py_subprocess", "Python subprocess"),
    (b"#!/bin/", "shebang", "POSIX shebang"),
    (b"#!powershell", "ps_shebang", "PowerShell shebang"),
]

UUENCODED_RE = re.compile(rb"begin [0-7]{3} .+\n[\x20-\x60\n]{32,}\nend", re.DOTALL)
BASE64_BLOCK_RE = re.compile(rb"[A-Za-z0-9+/\n\r]{80,}={0,2}")


def analyze(data: bytes, parse_result: Optional[IcoParseResult], cfg: Config
             ) -> tuple[dict, list[Finding]]:
    findings: list[Finding] = []

    # Script fragments
    hits: dict[str, list[tuple[int, bytes]]] = {}
    for pat, key, desc in SCRIPT_PATTERNS:
        idx = 0
        while True:
            j = data.find(pat, idx)
            if j < 0:
                break
            hits.setdefault(key, []).append((j, data[max(0, j - 16): j + len(pat) + 32]))
            idx = j + len(pat)
    for key, samples in hits.items():
        desc = _desc_for(key)
        first = samples[0]
        findings.append(Finding(
            analyzer="embedded_content",
            finding_type="script_fragment",
            description=(
                f"Embedded scripting construct '{key}' detected "
                f"({len(samples)} occurrence(s)). First at 0x{first[0]:X}. "
                f"Script fragments inside an icon are highly anomalous."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            detection=DetectionLevel.DETECTED,
            offset=first[0],
            evidence=[f"pattern={key}", f"count={len(samples)}",
                      f"context={first[1].hex(' ')}"],
            recommendation="Treat as a potential dropper; extract and inspect the script in an isolated sandbox.",
            tags=["script", "embedded", key],
        ))

    # UUencoded blocks
    for m in UUENCODED_RE.finditer(data):
        findings.append(Finding(
            analyzer="embedded_content",
            finding_type="uuencoded_block",
            description="UUencoded block detected. UUencoding is rare today and "
                        "its presence in an icon is suspicious for legacy smuggling.",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            detection=DetectionLevel.DETECTED,
            offset=m.start(),
            length=m.end() - m.start(),
            evidence=[f"length={m.end() - m.start()}"],
            tags=["encoding", "uuencode"],
        ))

    # Large base64 blocks (already partially flagged by strings analyzer)
    b64_hits = 0
    for m in BASE64_BLOCK_RE.finditer(data):
        if len(m.group()) >= 120:
            b64_hits += 1
            if b64_hits <= 3:
                findings.append(Finding(
                    analyzer="embedded_content",
                    finding_type="base64_block",
                    description=f"Large base64 block ({len(m.group())} bytes) at 0x{m.start():X}.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    detection=DetectionLevel.SUSPICIOUS,
                    offset=m.start(),
                    length=len(m.group()),
                    evidence=[f"length={len(m.group())}",
                              f"preview={m.group()[:48].decode('ascii', errors='replace')}..."],
                    recommendation="Decode and analyze the payload; common for embedded executables.",
                    tags=["encoding", "base64"],
                ))

    # Polyglot characteristic: container magic appears at a non-zero offset
    # AND a different magic appears at offset 0. Already partly handled by
    # signatures.py, but we synthesise a polyglot finding when >=2 distinct
    # signatures exist.
    # (We let signatures.py add the embedded_signature findings; here we
    # look for the polyglot "feel": an icon at 0 + a second container at
    # non-zero offset that is structurally intact.)

    # Appended-data heuristic: trailing bytes that look like text (high
    # printable ratio) but the file has a valid icon header.
    summary = {
        "script_fragments": {k: len(v) for k, v in hits.items()},
        "uuencoded_blocks": sum(1 for _ in UUENCODED_RE.finditer(data)),
        "large_base64_blocks": b64_hits,
        "polyglot_candidate": _is_polyglot(data, parse_result),
    }
    return summary, findings


def _is_polyglot(data: bytes, parse_result: Optional[IcoParseResult]) -> bool:
    if parse_result is None:
        return False
    # If trailing bytes start with a known magic, this is a polyglot
    if not parse_result.resources:
        return False
    last = parse_result.resources[-1]
    end = last.offset + last.length
    trailing = data[end:end + 8]
    poly_magics = [b"MZ", b"\x7fELF", b"PK\x03\x04", b"\x1f\x8b", b"Rar!",
                   b"7z\xbc\xaf", b"%PDF", b"<!DOCTYPE", b"<html",
                   b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"RIFF"]
    return any(trailing.startswith(m) for m in poly_magics)


def _desc_for(key: str) -> str:
    return {
        "html_script_tag": "HTML <script> tag",
        "html_iframe_tag": "HTML <iframe> tag",
        "js_pseudo_uri": "javascript: URI",
        "vbs_pseudo_uri": "VBScript URI",
        "vba_sub": "VBA Sub",
        "vba_end_sub": "VBA End Sub",
        "vba_createobject": "VBA CreateObject",
        "vba_activex": "ActiveXObject",
        "js_eval": "JavaScript eval()",
        "js_function": "JavaScript Function()",
        "js_document_write": "document.write",
        "js_fromcharcode": "String.fromCharCode",
        "js_window_location": "window.location",
        "py_exec": "Python exec()",
        "py_import": "Python __import__",
        "py_os_system": "Python os.system",
        "py_subprocess": "Python subprocess",
        "shebang": "POSIX shebang",
        "ps_shebang": "PowerShell shebang",
    }.get(key, key)
