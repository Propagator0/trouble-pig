"""Tests for the ICO container parser."""
from __future__ import annotations

import struct

from unicon.parsers.ico import looks_like_ico, parse_ico


def test_parses_normal_ico(normal_ico):
    data = normal_ico.read_bytes()
    assert looks_like_ico(data)
    r = parse_ico(data)
    assert r.header.reserved == 0
    assert r.header.type_id == 1
    assert r.header.count == 1
    assert len(r.resources) == 1
    assert r.resources[0].kind == "bmp"
    assert r.resources[0].width == 16
    assert r.resources[0].height == 16
    assert r.trailing_bytes == 0
    assert r.overlaps == []


def test_multi_res_has_four_entries(multi_res_ico):
    data = multi_res_ico.read_bytes()
    r = parse_ico(data)
    assert len(r.resources) == 4
    kinds = {rec.kind for rec in r.resources}
    assert "bmp" in kinds
    assert "png" in kinds


def test_corrupted_header_flags_anomaly(corrupted_header_ico):
    data = corrupted_header_ico.read_bytes()
    # The file still has valid magic (00 00 01 00) but reserved byte is non-zero
    # at offset 0. looks_like_ico checks reserved==0, so this will return False
    # for the magic check. parse_ico still runs and flags it.
    r = parse_ico(data)
    assert any("reserved" in a.lower() for a in r.anomalies)


def test_truncated_reports_truncation(truncated_ico):
    data = truncated_ico.read_bytes()
    r = parse_ico(data)
    assert r.truncated
    assert any("truncated" in a.lower() for a in r.anomalies)


def test_appended_pe_has_trailing_bytes(appended_pe_ico):
    data = appended_pe_ico.read_bytes()
    r = parse_ico(data)
    assert r.trailing_bytes > 0
    assert any("trailing" in a.lower() for a in r.anomalies)


def test_duplicate_resources_detected(duplicate_ico):
    data = duplicate_ico.read_bytes()
    r = parse_ico(data)
    assert len(r.resources) == 2
    assert r.resources[0].data == r.resources[1].data


def test_png_backed_resource_classified_as_png(png_ico):
    data = png_ico.read_bytes()
    r = parse_ico(data)
    assert len(r.resources) == 1
    assert r.resources[0].kind == "png"


def test_bad_magic_rejected():
    assert not looks_like_ico(b"\x00\x00\x03\x00\x01\x00")
    assert not looks_like_ico(b"")
    assert not looks_like_ico(b"\xff" * 16)


def test_negative_offset_handled():
    """A bogus offset should not crash; should produce an anomaly."""
    # Build a header with one entry pointing past EOF
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, 999, 99999)
    data = header + entry
    r = parse_ico(data)
    assert any("out-of-bounds" in a.lower() or "past eof" in a.lower() for a in r.anomalies)
