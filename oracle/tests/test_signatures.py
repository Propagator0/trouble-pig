"""Tests for the signature scanner."""
from __future__ import annotations

import struct

from unicon.analyzers.signatures import scan, _validate_ico


def _fake_pe() -> bytes:
    pe = bytearray(b"MZ" + b"\x00" * 0x3E)  # 0x40 bytes total
    struct.pack_into("<I", pe, 0x3C, 0x40)  # e_lfanew -> PE header
    pe += b"PE\x00\x00" + b"\x00" * 64
    return bytes(pe)


def test_pe_detected_in_appended_data():
    data = b"\x00\x00\x01\x00\x01\x00" + b"\x00" * 16 + _fake_pe()
    hits, findings = scan(data)
    pe_hits = [h for h in hits if h.name.startswith("PE")]
    assert any(h.offset > 0 for h in pe_hits)


def test_zip_detected_in_appended_data():
    # Minimal valid ZIP local file header
    lf = struct.pack("<IHHHHHIIIHH",
                     0x04034b50,  # PK\x03\x04 as little-endian uint32
                     20, 0, 0, 0, 0, 0, 0, 0, 9, 0)  # version, flags, method, ...
    data = b"\x00\x00\x01\x00\x01\x00" + b"\x00" * 16 + lf + b"file.txt\x00" * 64
    hits, findings = scan(data)
    zip_hits = [h for h in hits if h.name.startswith("ZIP")]
    assert any(h.offset > 0 for h in zip_hits)


def test_ico_false_positive_rejected():
    """The byte pattern \\x00\\x00\\x01\\x00 in a directory entry should
    NOT be reported as a nested ICO when the surrounding bytes don't form
    a plausible ICO header."""
    # Build a directory entry whose tail spells 00 00 01 00 but the
    # following bytes don't form a valid ICO.
    entry = struct_bytes()
    data = b"\x00\x00\x01\x00\x01\x00" + entry + b"\xff" * 200
    hits, _ = scan(data)
    ico_hits = [h for h in hits if h.name.startswith("ICO/CUR")]
    # Only the legitimate offset-0 hit should remain
    assert all(h.offset == 0 for h in ico_hits)


def struct_bytes():
    import struct
    # width=16, height=16, cc=0, res=0, planes=1, bc=32, size=100, off=22
    return struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, 100, 22)


def test_png_signature_at_offset_zero():
    data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
    hits, _ = scan(data)
    png = [h for h in hits if h.name == "PNG image"]
    assert png and png[0].offset == 0


def test_jpeg_signature():
    data = b"\xff\xd8\xff\xe0" + b"\x00" * 64
    hits, _ = scan(data)
    assert any(h.name == "JPEG image" for h in hits)


def test_embedded_signature_produces_finding():
    data = b"\x00\x00\x01\x00\x01\x00" + b"\x00" * 16 + _fake_pe()
    _, findings = scan(data)
    assert any(f.finding_type == "embedded_signature" for f in findings)
