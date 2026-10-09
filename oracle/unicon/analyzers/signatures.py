"""Recursive magic-byte signature scanning.

We do not stop at the file's first bytes. We scan the entire file for
embedded signatures that would indicate nested or appended content —
PE, ELF, ZIP, GZIP, RAR, 7z, PDF, JPEG, PNG, GIF, WebP, SQLite, HTML,
JavaScript, XML, TAR, and several scripting/encoding artefacts.

Each signature has:
  - A matcher (prefix bytes, possibly with a mask for variable bits)
  - A "structural validator" that examines bytes around the hit to
    reject false positives (e.g. a single `PK` byte is meaningless)
  - A confidence rating reflecting how specific the signature is

We record every hit with its offset so an analyst can carve the data out.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Optional

from ..core.models import Confidence, DetectionLevel, Finding, MagicHit, Severity


@dataclass
class Signature:
    name: str
    mime: str
    prefix: bytes
    min_length: int            # minimum bytes after the prefix needed to validate
    confidence: Confidence
    validator: Optional[Callable[[bytes, int], tuple[bool, str]]] = None
    note: str = ""


def _validate_pe(data: bytes, off: int) -> tuple[bool, str]:
    # MZ + e_lfanew -> PE\0\0
    if off + 0x40 > len(data):
        return False, "header truncated"
    try:
        e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
    except struct.error:
        return False, "e_lfanew unreadable"
    pe_off = off + e_lfanew
    if pe_off + 4 > len(data):
        return False, "PE header pointer past EOF"
    if data[pe_off: pe_off + 4] == b"PE\x00\x00":
        return True, f"PE header at +0x{e_lfanew:X}"
    return False, "no PE magic at e_lfanew"


def _validate_zip(data: bytes, off: int) -> tuple[bool, str]:
    # PK\x03\x04 — local file header. Validate version + filename length sane.
    if off + 30 > len(data):
        return False, "truncated LFH"
    # Local file header layout from offset+4:
    #   version(H) flags(H) method(H) mtime(H) mdate(H)
    #   crc(I) csize(I) usize(I) fn_len(H) ex_len(H)
    version, _flags, _method, _mtime, _mdate, _crc, _csize, _usize, fn_len, ex_len = \
        struct.unpack_from("<HHHHHIIIHH", data, off + 4)
    if version > 100 or fn_len > 4096:
        return False, f"implausible version/filename length ({version}/{fn_len})"
    if off + 30 + fn_len + ex_len > len(data):
        return False, "filename extends past EOF"
    return True, f"version={version}, filename_len={fn_len}"


def _validate_pdf(data: bytes, off: int) -> tuple[bool, str]:
    if off + 6 > len(data):
        return False, "truncated"
    # PDF should have a binary comment line followed by an object
    head = data[off: off + 1024]
    if b"obj" in head and (b"%PDF-" in head or b"endobj" in head):
        return True, "PDF trailer + object present"
    return True, "PDF header present"


def _validate_html(data: bytes, off: int) -> tuple[bool, str]:
    window = data[off: off + 512].lower()
    if any(tok in window for tok in (b"<html", b"<!doctype", b"<head", b"<script", b"<body")):
        return True, "HTML tag present"
    return False, "no HTML tags nearby"


def _validate_js(data: bytes, off: int) -> tuple[bool, str]:
    # Very heuristic. JavaScript snippet indicators.
    window = data[off: off + 256]
    if any(tok in window for tok in (b"function", b"var ", b"eval(", b"document.",
                                     b"window.", b"=>", b"new ", b"this.")):
        return True, "JS constructs present"
    return False, "no JS constructs nearby"


def _validate_ico(data: bytes, off: int) -> tuple[bool, str]:
    """Validate an embedded ICO/CUR signature by checking the directory
    is structurally plausible. This cuts down on false positives from
    directory-entry byte patterns that happen to spell \\x00\\x00\\x01\\x00.
    """
    if off + 6 + 16 > len(data):
        return False, "header+first entry truncated"
    import struct
    reserved, type_id, count = struct.unpack_from("<HHH", data, off)
    if reserved != 0 or type_id not in (1, 2):
        return False, f"reserved/type invalid ({reserved},{type_id})"
    if count == 0 or count > 64:
        return False, f"implausible count {count}"
    # First directory entry
    e_off = off + 6
    width_b, height_b, color_count, e_reserved, planes, bit_count = \
        struct.unpack_from("<BBBBHH", data, e_off)
    if e_reserved != 0:
        return False, f"first entry reserved={e_reserved} (must be 0)"
    if bit_count not in (0, 1, 2, 4, 8, 16, 24, 32):
        return False, f"first entry bit_count={bit_count} invalid"
    if planes not in (0, 1, 2, 4):
        return False, f"first entry planes={planes} implausible"
    # Width/height byte: 0 means 256, otherwise must be a known icon size
    valid_dims = {0, 1, 4, 8, 12, 16, 20, 24, 32, 40, 48, 60, 64, 72, 96,
                  120, 128, 144, 180, 192, 256}
    if width_b not in valid_dims:
        return False, f"first entry width byte {width_b} not a known icon size"
    # ICONDIRENTRY: dwBytesInRes at +8, dwImageOffset at +12
    data_size, data_offset = struct.unpack_from("<II", data, e_off + 8)
    if data_size < 8 or data_size > len(data):
        return False, f"first entry size implausible ({data_size})"
    if data_offset + data_size > len(data) + 1024:
        return False, "first entry points past EOF"
    return True, f"type={type_id}, count={count}, first={width_b}x{height_b}, depth={bit_count}"


def _validate_elf(data: bytes, off: int) -> tuple[bool, str]:
    if off + 5 > len(data):
        return False, "truncated ELF ident"
    ei_class = data[off + 4]
    if ei_class not in (1, 2):
        return False, f"invalid EI_CLASS={ei_class}"
    return True, f"ELF class={ei_class}"


def _validate_gzip(data: bytes, off: int) -> tuple[bool, str]:
    if off + 10 > len(data):
        return False, "truncated gzip header"
    _id1, _id2, _cm, _flg, _mtime, _xfl, _os = struct.unpack_from("<BBBBIBB", data, off)
    return True, f"compression method={_cm}, os={_os}"


def _validate_rar(data: bytes, off: int) -> tuple[bool, str]:
    if off + 7 > len(data):
        return False, "truncated"
    if data[off: off + 7] == b"Rar!\x1a\x07\x01" or data[off: off + 7] == b"Rar!\x1a\x07\x00":
        return True, "RAR v5/v4 magic"
    return False, "RAR-like but not exact"


def _validate_7z(data: bytes, off: int) -> tuple[bool, str]:
    if off + 6 > len(data):
        return False, "truncated"
    return data[off: off + 6] == b"7z\xbc\xaf\x27\x1c", "7z signature"


def _validate_tar(data: bytes, off: int) -> tuple[bool, str]:
    # ustar magic at offset 257 within the header
    if off + 257 + 5 > len(data):
        return False, "truncated"
    if data[off + 257: off + 262] == b"ustar":
        return True, "ustar magic present"
    return False, "no ustar at +257"


def _validate_sqlite(data: bytes, off: int) -> tuple[bool, str]:
    if off + 16 > len(data):
        return False, "truncated"
    if data[off: off + 16] == b"SQLite format 3\x00":
        return True, "SQLite header"
    return False, "not exact SQLite header"


def _validate_png(data: bytes, off: int) -> tuple[bool, str]:
    if off + 8 > len(data):
        return False, "truncated"
    if data[off: off + 8] == b"\x89PNG\r\n\x1a\n":
        return True, "PNG signature"
    return False, "not exact PNG signature"


def _validate_jpeg(data: bytes, off: int) -> tuple[bool, str]:
    if off + 3 > len(data):
        return False, "truncated"
    # FF D8 FF e0/e1/db/ee etc.
    if data[off: off + 3] == b"\xff\xd8\xff":
        return True, f"JPEG marker {data[off+2]:#04x}"
    return False, "not JPEG SOI"


def _validate_webp(data: bytes, off: int) -> tuple[bool, str]:
    if off + 12 > len(data):
        return False, "truncated"
    if data[off: off + 4] == b"RIFF" and data[off + 8: off + 12] == b"WEBP":
        return True, "RIFF/WEBP"
    return False, "no WEBP form"


SIGNATURES: list[Signature] = [
    Signature("PE/COFF executable", "application/x-msdownload", b"MZ", 64,
              Confidence.HIGH, _validate_pe, "Windows/DOS executable"),
    Signature("ELF executable", "application/x-elf", b"\x7fELF", 5,
              Confidence.VERY_HIGH, _validate_elf, "Linux/Unix executable"),
    Signature("ZIP archive (LFH)", "application/zip", b"PK\x03\x04", 30,
              Confidence.HIGH, _validate_zip, "Also JAR/APK/EPUB/DOCX container"),
    Signature("ZIP archive (CD)", "application/zip", b"PK\x05\x06", 22,
              Confidence.HIGH, _validate_zip, "End-of-central-directory"),
    Signature("ZIP spanned", "application/zip", b"PK\x07\x08", 8,
              Confidence.MEDIUM, None, "Data descriptor"),
    Signature("GZIP", "application/gzip", b"\x1f\x8b", 10,
              Confidence.VERY_HIGH, _validate_gzip, ""),
    Signature("RAR archive", "application/vnd.rar", b"Rar!\x1a\x07", 7,
              Confidence.VERY_HIGH, _validate_rar, ""),
    Signature("7-Zip archive", "application/x-7z-compressed", b"7z\xbc\xaf\x27\x1c", 6,
              Confidence.VERY_HIGH, _validate_7z, ""),
    Signature("PDF document", "application/pdf", b"%PDF-", 6,
              Confidence.HIGH, _validate_pdf, "Embedded PDF is unusual in an icon"),
    Signature("JPEG image", "image/jpeg", b"\xff\xd8\xff", 3,
              Confidence.VERY_HIGH, _validate_jpeg, ""),
    Signature("PNG image", "image/png", b"\x89PNG\r\n\x1a\n", 8,
              Confidence.VERY_HIGH, _validate_png, ""),
    Signature("GIF image", "image/gif", b"GIF89a", 6,
              Confidence.VERY_HIGH, None, "Or GIF87a"),
    Signature("GIF image", "image/gif", b"GIF87a", 6,
              Confidence.VERY_HIGH, None, ""),
    Signature("WebP image", "image/webp", b"RIFF", 12,
              Confidence.MEDIUM, _validate_webp, "RIFF container"),
    Signature("BMP image", "image/bmp", b"BM", 14,
              Confidence.MEDIUM, None, "Common; only flag inside non-BMP context"),
    Signature("ICO/CUR container", "image/x-icon", b"\x00\x00\x01\x00", 22,
              Confidence.VERY_HIGH, _validate_ico, "Nested icon-in-icon"),
    Signature("CUR container", "image/x-icon", b"\x00\x00\x02\x00", 22,
              Confidence.VERY_HIGH, _validate_ico, "Cursor"),
    Signature("TAR archive", "application/x-tar", b"", 262,
              Confidence.MEDIUM, _validate_tar, "ustar at +257"),
    Signature("SQLite database", "application/vnd.sqlite3", b"SQLite format 3\x00", 16,
              Confidence.VERY_HIGH, _validate_sqlite, "Unusual embedded database"),
    Signature("XML document", "application/xml", b"<?xml", 5,
              Confidence.HIGH, None, "Possibly SVG/XAML payload"),
    Signature("HTML document", "text/html", b"<!DOCTYPE", 9,
              Confidence.MEDIUM, _validate_html, "Blink/WebView browsers may auto-render"),
    Signature("HTML document", "text/html", b"<html", 5,
              Confidence.MEDIUM, _validate_html, ""),
    Signature("JavaScript", "application/javascript", b"//", 2,
              Confidence.LOW, _validate_js, "Heuristic only"),
    Signature("PowerShell script", "application/x-powershell", b"<# ", 3,
              Confidence.LOW, None, "PowerShell block-comment opener"),
]


def scan(data: bytes, *, step: int = 1, max_hits: int = 2000
         ) -> tuple[list[MagicHit], list[Finding]]:
    hits: list[MagicHit] = []
    findings: list[Finding] = []

    # Special case: TAR has no fixed prefix; we have to scan for ustar at +257
    # via a sliding approach. Handle it separately.
    n = len(data)

    # Pre-compute positions of the first byte of each signature
    first_byte_idx: dict[int, list[Signature]] = {}
    for sig in SIGNATURES:
        if not sig.prefix:
            continue
        first_byte_idx.setdefault(sig.prefix[0], []).append(sig)

    pos = 0
    while pos < n and len(hits) < max_hits:
        b = data[pos]
        candidates = first_byte_idx.get(b, ())
        for sig in candidates:
            plen = len(sig.prefix)
            if pos + plen > n:
                continue
            if data[pos: pos + plen] != sig.prefix:
                continue
            # Validate
            ok, note = True, ""
            if sig.validator is not None:
                ok, note = sig.validator(data, pos)
            if not ok:
                continue
            hex_preview = data[pos: pos + min(16, plen + 8)].hex(" ")
            hits.append(MagicHit(
                name=sig.name, offset=pos, length=plen,
                confidence=sig.confidence, mime=sig.mime,
                note=note or sig.note, hex_preview=hex_preview,
            ))
            # Skip past the prefix to avoid duplicate same-byte matches
            pos += plen
            break
        else:
            pos += step

    # TAR ustar scan
    if n >= 262:
        idx = 0
        while idx < n - 262 and len(hits) < max_hits:
            j = data.find(b"ustar", idx)
            if j < 0:
                break
            if j >= 257 and data[j - 257: j - 257 + 5] in (b"ustar",):
                hits.append(MagicHit(
                    name="TAR archive", offset=j - 257, length=512,
                    confidence=Confidence.MEDIUM, mime="application/x-tar",
                    note="ustar magic at +257", hex_preview="ustar"
                ))
            idx = j + 1

    # Promote the hits that are NOT at offset 0 (i.e. embedded) into findings.
    # Offset-0 hits are normal "this is the file type" and are handled by
    # the identification analyzer; we still surface them as informational.
    embedded = [h for h in hits if h.offset > 0]
    for h in embedded:
        sev = Severity.HIGH if h.name.startswith(("PE", "ELF", "ZIP", "RAR", "7-", "GZIP", "PDF", "SQLite")) else Severity.MEDIUM
        findings.append(Finding(
            analyzer="signatures",
            finding_type="embedded_signature",
            description=(
                f"Embedded {h.name} signature detected at offset 0x{h.offset:X}. "
                f"An embedded executable/archive inside an icon is highly "
                f"unusual and may indicate an appended or smuggled payload."
            ),
            severity=sev,
            confidence=h.confidence,
            detection=DetectionLevel.DETECTED if h.confidence >= Confidence.HIGH else DetectionLevel.SUSPICIOUS,
            offset=h.offset,
            length=h.length,
            evidence=[h.hex_preview, f"mime={h.mime}", h.note],
            recommendation="Carve bytes from this offset and analyze the embedded object in isolation.",
            tags=["embedded", "signature", _slug(h.name)],
        ))

    return hits, findings


def _slug(name: str) -> str:
    return name.lower().replace("/", "_").replace(" ", "_")
