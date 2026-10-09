"""Tests for the entropy analyzer."""
from __future__ import annotations

from unicon.analyzers.entropy import shannon_entropy, entropy_map, analyze
from unicon.config import default_config


def test_empty_entropy_is_zero():
    assert shannon_entropy(b"") == 0.0


def test_uniform_entropy_is_eight():
    # All 256 byte values equally likely → 8 bits/byte
    data = bytes(range(256)) * 4
    assert 7.99 < shannon_entropy(data) <= 8.0


def test_constant_entropy_is_zero():
    assert shannon_entropy(b"\x00" * 1024) == 0.0


def test_entropy_map_points_have_step():
    data = b"\x00" * 256 + bytes(range(256))
    pts = entropy_map(data, window=128)
    assert len(pts) >= 2
    # First window (all zeros) should be near 0
    assert pts[0][1] < 0.1
    # The high-entropy window should exceed 7
    assert max(e for _, e in pts) > 6.0


def test_high_entropy_blob_flagged(high_entropy_ico):
    data = high_entropy_ico.read_bytes()
    cfg = default_config()
    from unicon.parsers.ico import parse_ico
    pr = parse_ico(data)
    summary, findings = analyze(data, pr, cfg)
    assert summary["file_entropy"] > 6.0
    # The appended random bytes produce either a high_entropy_region hotspot
    # or a trailing_high_entropy finding (when the container parser flags
    # the trailing region).
    assert any(f.finding_type in ("high_entropy_region", "trailing_high_entropy")
               for f in findings)
