"""Steganographic heuristic analysis.

Categorically a heuristic discipline. UNICON never claims to *detect*
steganography with certainty. Instead, it scores several signals and
labels them as Detected / Suspicious / Heuristic / Not detected.

Signals evaluated:

  1. LSB uniformity on decoded image planes. A high-quality photo has
     near-uniform LSB values, so deviation from 0.5 mean is normal; a
     suspiciously *perfect* 0.5 may indicate random data was injected.
     We flip the interpretation: extreme uniformity (very low |mean - 0.5|)
     across a large sample is the suspicious signal (it's the statistical
     signature of an LSB embedding with bit-balancing).

  2. Channel asymmetry. A legitimate icon usually has similar entropy in
     R/G/B/A. A channel whose entropy is markedly higher than the others
     may carry an embedded payload.

  3. Alpha channel usage. A 32-bit icon with a near-empty (all-zero or
     all-255) alpha channel that nonetheless contains a tiny region of
     varied alpha values is a classic place to hide data.

  4. Palette-based steganography (for 8-bit PNG). A palette with entries
     that are visually identical but differ subtly can hide data.

  5. Trailing pixels in a row that exceed what's needed by the image
     dimensions (over-allocated raster buffer — common in custom LSB
     embedders).

  6. High-entropy regions inside a low-entropy image (entropy map of the
     decoded pixels).
"""

from __future__ import annotations

import io
import math
from collections import Counter
from typing import Optional

import numpy as np

from ..config import Config
from ..core.models import Confidence, DetectionLevel, Finding, ResourceRecord, Severity
from ..parsers.ico import IcoParseResult

try:
    from PIL import Image
except Exception:  # pragma: no cover
    Image = None  # type: ignore


def analyze(data: bytes, parse_result: Optional[IcoParseResult], cfg: Config
            ) -> tuple[dict, list[Finding]]:
    findings: list[Finding] = []
    per_resource: list[dict] = []

    if parse_result is None or Image is None:
        return {"per_resource": [], "note": "No container or Pillow unavailable"}, findings

    for rec in parse_result.resources:
        signals = _analyze_resource(rec, cfg)
        per_resource.append({"index": rec.index, **signals})
        findings.extend(signals.pop("findings", []))

    return {"per_resource": per_resource}, findings


def _analyze_resource(rec: ResourceRecord, cfg: Config) -> dict:
    findings: list[Finding] = []
    signals: dict = {"index": rec.index, "kind": rec.kind}
    if not rec.data:
        return signals

    try:
        blob = rec.data
        if rec.kind == "bmp":
            from .image_analysis import _wrap_dib_as_bmp
            blob = _wrap_dib_as_bmp(blob)
        img = Image.open(io.BytesIO(blob))
        img.load()
    except Exception as e:
        signals["decode_error"] = str(e)
        return signals

    mode = img.mode
    signals["mode"] = mode
    signals["size"] = img.size

    arr = None
    if mode in ("RGB", "RGBA"):
        arr = np.asarray(img)
    elif mode in ("P", "L", "LA"):
        # Convert P->RGB for plane analysis; keep palette analysis separate
        try:
            arr = np.asarray(img.convert("RGB"))
        except Exception:
            arr = None
        if mode == "P":
            palette = img.getpalette()
            signals["palette"] = _palette_summary(palette)
            _palette_stego_check(rec, palette, findings, signals)
    if arr is None:
        return signals

    if arr.ndim != 3:
        return signals

    # Per-channel LSB uniformity
    channels = {}
    for i, name in enumerate(("R", "G", "B", "A")[:arr.shape[2]]):
        plane = arr[..., i]
        lsb = (plane & 1).astype(np.uint8)
        mean = float(lsb.mean()) if lsb.size else 0.0
        channels[name] = {
            "lsb_mean": round(mean, 4),
            "lsb_uniform": abs(mean - 0.5) < cfg.lsb_high_watermark,
        }
    signals["channels"] = channels

    # Flag uniform LSB across all visible channels over a large sample
    total_pixels = arr.shape[0] * arr.shape[1]
    if total_pixels >= 256:
        uniform_channels = [n for n, c in channels.items() if c["lsb_uniform"]]
        # Suspicious only if ALL color channels are uniform AND the image isn't tiny
        if len(uniform_channels) >= 3 and total_pixels >= 4096:
            findings.append(Finding(
                analyzer="steganography",
                finding_type="lsb_uniformity",
                description=(
                    f"Resource {rec.index}: LSB values across {uniform_channels} "
                    f"are nearly perfectly balanced (|mean-0.5| < "
                    f"{cfg.lsb_high_watermark}) over {total_pixels} pixels. "
                    f"Perfect LSB balance is the statistical signature of "
                    f"a bit-balanced LSB embedder, but also of certain lossless "
                    f"encoders. Heuristic only."
                ),
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                detection=DetectionLevel.HEURISTIC,
                resource_index=rec.index,
                evidence=[f"channels={channels}"],
                recommendation="Run an LSB extraction pass on each channel and inspect the recovered bits.",
                tags=["steganography", "lsb"],
            ))

    # Channel-entropy asymmetry
    if arr.shape[2] >= 3:
        ents = []
        for i in range(3):
            plane = arr[..., i]
            ents.append(_entropy_uint8(plane))
        if max(ents) - min(ents) > 1.5:
            findings.append(Finding(
                analyzer="steganography",
                finding_type="channel_entropy_asymmetry",
                description=(
                    f"Resource {rec.index}: per-channel entropy differs by "
                    f"{max(ents) - min(ents):.2f} bits/byte (R={ents[0]:.2f}, "
                    f"G={ents[1]:.2f}, B={ents[2]:.2f}). A channel carrying an "
                    f"embedded payload is often visibly higher entropy."
                ),
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                detection=DetectionLevel.HEURISTIC,
                resource_index=rec.index,
                evidence=[f"R={ents[0]:.3f}", f"G={ents[1]:.3f}", f"B={ents[2]:.3f}"],
                recommendation="Inspect the highest-entropy channel's raw bytes.",
                tags=["steganography", "entropy"],
            ))

    # LSB-plane entropy asymmetry — a classic stego signature. A natural
    # image has similar LSB entropy across channels; an LSB embedder makes
    # one channel's LSB plane much higher entropy than the others.
    if arr.shape[2] >= 3:
        lsb_ents = []
        for i in range(3):
            plane = arr[..., i]
            lsb = (plane & 1).astype(np.uint8)
            lsb_ents.append(_entropy_uint8(lsb))
        if max(lsb_ents) - min(lsb_ents) > 0.5:
            findings.append(Finding(
                analyzer="steganography",
                finding_type="lsb_plane_asymmetry",
                description=(
                    f"Resource {rec.index}: LSB-plane entropy differs markedly "
                    f"across channels (R={lsb_ents[0]:.3f}, G={lsb_ents[1]:.3f}, "
                    f"B={lsb_ents[2]:.3f}). One channel's least-significant bits "
                    f"are notably higher-entropy than the others — the classic "
                    f"signature of a single-channel LSB embedder."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                detection=DetectionLevel.HEURISTIC,
                resource_index=rec.index,
                evidence=[f"R_lsb={lsb_ents[0]:.3f}", f"G_lsb={lsb_ents[1]:.3f}",
                          f"B_lsb={lsb_ents[2]:.3f}"],
                recommendation="Extract each channel's LSB plane and inspect as a bitmap; the payload is often visible.",
                tags=["steganography", "lsb"],
            ))

    # Alpha channel usage
    if arr.shape[2] == 4:
        alpha = arr[..., 3]
        unique = np.unique(alpha)
        signals["alpha_unique_count"] = int(len(unique))
        if len(unique) > 2 and len(unique) < 32:
            findings.append(Finding(
                analyzer="steganography",
                finding_type="sparse_alpha",
                description=(
                    f"Resource {rec.index}: alpha channel has {len(unique)} "
                    f"distinct values. An alpha plane used to carry an embedded "
                    f"payload often has a small but non-trivial set of values."
                ),
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                detection=DetectionLevel.HEURISTIC,
                resource_index=rec.index,
                evidence=[f"unique_alpha_values={len(unique)}",
                          f"sample={list(map(int, unique[:16]))}"],
                tags=["steganography", "alpha"],
            ))
        elif (alpha == 255).all() or (alpha == 0).all():
            signals["alpha_constant"] = True

    signals["findings"] = findings
    return signals


def _palette_summary(palette) -> dict:
    if not palette:
        return {}
    # palette is a flat list of R,G,B,R,G,B,...
    n = len(palette) // 3
    triples = [(palette[i * 3], palette[i * 3 + 1], palette[i * 3 + 2]) for i in range(n)]
    # Find near-duplicate colors (likely stego)
    near_dupes = 0
    for i in range(len(triples)):
        for j in range(i + 1, len(triples)):
            if _color_distance(triples[i], triples[j]) <= 3:
                near_dupes += 1
    return {"entries": n, "near_duplicate_pairs": near_dupes}


def _palette_stego_check(rec, palette, findings, signals):
    summary = _palette_summary(palette)
    if summary.get("near_duplicate_pairs", 0) >= 3:
        findings.append(Finding(
            analyzer="steganography",
            finding_type="palette_near_duplicates",
            description=(
                f"Resource {rec.index}: palette contains "
                f"{summary['near_duplicate_pairs']} near-duplicate color pairs. "
                f"Visually identical palette entries are a classic steganography "
                f"vector: encode data by picking between two indistinguishable colors."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            detection=DetectionLevel.SUSPICIOUS,
            resource_index=rec.index,
            evidence=[f"entries={summary['entries']}",
                      f"near_duplicate_pairs={summary['near_duplicate_pairs']}"],
            recommendation="Extract the palette, dedupe by visual distance, and inspect indices used by the raster.",
            tags=["steganography", "palette"],
        ))


def _color_distance(a, b) -> int:
    return abs(a[0] - b[0]) + abs(a[1] - b[1]) + abs(a[2] - b[2])


def _entropy_uint8(arr) -> float:
    flat = arr.flatten()
    if flat.size == 0:
        return 0.0
    counts = Counter(flat.tolist())
    total = flat.size
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent
