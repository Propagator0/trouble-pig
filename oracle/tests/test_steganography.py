"""Tests for steganographic heuristics."""
from __future__ import annotations

from unicon.analyzers.steganography import analyze
from unicon.config import default_config
from unicon.parsers.ico import parse_ico


def test_lsb_stego_flagged(lsb_stego_ico):
    data = lsb_stego_ico.read_bytes()
    pr = parse_ico(data)
    cfg = default_config()
    summary, findings = analyze(data, pr, cfg)
    # The LSB-encoded payload should trigger at least one stego finding
    # (lsb_uniformity or channel_entropy_asymmetry). LSB encoding with
    # balanced bits produces near-0.5 LSB mean.
    assert any(f.analyzer == "steganography" for f in findings)


def test_clean_icon_no_stego_flags(normal_ico):
    data = normal_ico.read_bytes()
    pr = parse_ico(data)
    cfg = default_config()
    summary, findings = analyze(data, pr, cfg)
    # A clean BMP-backed icon should not raise stego findings (beyond
    # informational). It might still emit LOW-confidence heuristics.
    high = [f for f in findings if f.severity.value >= 3]  # Medium+
    assert high == []


def test_uniform_image_lsb_balance():
    # A solid-color image has LSB all the same → |mean - 0.5| = 0.5 (not uniform)
    # That's fine; the heuristic only flags when |mean - 0.5| is very small.
    import io
    from PIL import Image
    img = Image.new("RGB", (32, 32), (128, 128, 128))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    png = buf.getvalue()
    # Wrap as an ICO
    import struct
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 32, 32, 0, 0, 1, 32, len(png), 22)
    data = header + entry + png
    pr = parse_ico(data)
    cfg = default_config()
    summary, findings = analyze(data, pr, cfg)
    # Solid color: LSB mean = 0 (128 & 1 = 0), so |mean-0.5| = 0.5 > threshold
    # → NOT flagged as uniform. Good — this confirms we don't false-positive
    # on solid colors.
    if summary.get("per_resource"):
        channels = summary["per_resource"][0].get("channels", {})
        for c in channels.values():
            assert abs(c["lsb_mean"] - 0.5) > 0.1
