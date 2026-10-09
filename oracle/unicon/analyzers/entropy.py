"""Entropy analyzer.

Shannon entropy is treated as an analytical signal, not a verdict. High
entropy is normal for compressed image data (PNG is deflate-compressed;
JPEG is inherently high-entropy). What we look for is *relative* anomaly:

  - A resource whose entropy is markedly different from the file's mean
  - A *region* of unusual entropy inside a resource (a localized hot spot)
  - Trailing-data regions whose entropy exceeds the icon's mean — these
    are prime suspects for encrypted/compressed smuggled payloads
  - Strings region entropy far above the printable-ASCII baseline
"""

from __future__ import annotations

import math
import struct
from collections import Counter
from dataclasses import dataclass
from typing import Optional

from ..config import Config
from ..core.models import Confidence, DetectionLevel, Finding, Severity
from ..parsers.ico import IcoParseResult


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def char_entropy(s: str) -> float:
    return shannon_entropy(s.encode("utf-8", errors="ignore"))


def entropy_map(data: bytes, window: int) -> list[tuple[int, float]]:
    """Sliding-window entropy map. Returns (offset, bits/byte) per window."""
    if not data or window <= 0:
        return []
    if len(data) <= window:
        return [(0, shannon_entropy(data))]
    points: list[tuple[int, float]] = []
    step = max(1, window // 2)  # 50% overlap
    for i in range(0, len(data) - window + 1, step):
        points.append((i, shannon_entropy(data[i:i + window])))
    return points


def analyze(data: bytes, parse_result: Optional[IcoParseResult], cfg: Config
            ) -> tuple[dict, list[Finding]]:
    findings: list[Finding] = []
    file_ent = shannon_entropy(data)
    emap = entropy_map(data, cfg.entropy_window)
    peak = max((e for _, e in emap), default=0.0)
    mean_region = sum(e for _, e in emap) / len(emap) if emap else 0.0

    # Hotspot regions (windows exceeding the high watermark)
    hotspots = [(off, e) for off, e in emap if e >= cfg.entropy_high_watermark]
    if hotspots:
        # Pick top 3 most extreme
        hotspots.sort(key=lambda t: t[1], reverse=True)
        for off, e in hotspots[:3]:
            findings.append(Finding(
                analyzer="entropy",
                finding_type="high_entropy_region",
                description=(
                    f"High-entropy region detected at offset 0x{off:X} "
                    f"({e:.3f} bits/byte, threshold {cfg.entropy_high_watermark}). "
                    f"May indicate compressed/encrypted/encoded content."
                ),
                severity=Severity.MEDIUM if e < 7.8 else Severity.HIGH,
                confidence=Confidence.LOW,
                detection=DetectionLevel.HEURISTIC,
                offset=off,
                length=cfg.entropy_window,
                evidence=[f"bits_per_byte={e:.3f}"],
                recommendation="Examine the bytes at this offset; correlate with signature/string hits.",
                tags=["entropy", "heuristic"],
            ))

    # Per-resource entropy + comparison to file mean
    per_resource: list[dict] = []
    if parse_result is not None:
        for rec in parse_result.resources:
            ent = shannon_entropy(rec.data)
            rec.entropy = ent
            per_resource.append({
                "index": rec.index, "kind": rec.kind,
                "offset": rec.offset, "length": rec.length,
                "entropy": ent,
            })
            if ent >= cfg.entropy_high_watermark and rec.kind != "png":
                # PNG is deflate-compressed; high entropy is expected there.
                findings.append(Finding(
                    analyzer="entropy",
                    finding_type="resource_high_entropy",
                    description=(
                        f"Resource {rec.index} ({rec.kind}) has entropy {ent:.3f} "
                        f"bits/byte, which is high for a non-PNG resource. PNGs are "
                        f"expected to be high-entropy; BMPs and raw blobs are not."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    detection=DetectionLevel.HEURISTIC,
                    resource_index=rec.index,
                    offset=rec.offset,
                    length=rec.length,
                    evidence=[f"bits_per_byte={ent:.3f}"],
                    tags=["entropy", "heuristic"],
                ))

    # Trailing-data entropy — if any.
    trailing_ent: Optional[float] = None
    if parse_result is not None and parse_result.trailing_bytes > 0:
        # Trailing region is from the end of last resource to EOF
        end = parse_result.resources[-1].offset + parse_result.resources[-1].length if parse_result.resources else (6 + parse_result.header.count * 16)
        trailing = data[end:]
        trailing_ent = shannon_entropy(trailing)
        if trailing_ent is not None and trailing_ent > max(file_ent - 1.0, 6.5):
            findings.append(Finding(
                analyzer="entropy",
                finding_type="trailing_high_entropy",
                description=(
                    f"Trailing data ({len(trailing)} bytes after last declared "
                    f"resource) has entropy {trailing_ent:.3f} bits/byte. Combined "
                    f"with the trailing-data structural finding, this is "
                    f"suspicious for an appended encrypted/compressed payload."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                detection=DetectionLevel.SUSPICIOUS,
                offset=end,
                length=len(trailing),
                evidence=[f"bits_per_byte={trailing_ent:.3f}"],
                recommendation="Carve the trailing bytes and analyze independently.",
                tags=["entropy", "trailing", "appended"],
            ))

    summary = {
        "file_entropy": round(file_ent, 4),
        "mean_window_entropy": round(mean_region, 4),
        "peak_window_entropy": round(peak, 4),
        "window_size": cfg.entropy_window,
        "hotspot_count": len(hotspots),
        "trailing_entropy": round(trailing_ent, 4) if trailing_ent is not None else None,
        "per_resource": per_resource,
        "map_points": [(off, round(e, 3)) for off, e in emap[:512]],  # cap for report
    }

    return summary, findings
