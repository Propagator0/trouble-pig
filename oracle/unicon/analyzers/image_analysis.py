"""Image-level analysis.

Treats the icon as an image (not just a binary container). Analyzes:
  - Dimensions, aspect ratio
  - Color palette / depth
  - Transparency
  - Duplicate / near-duplicate image entries (cross-references hashing.py
    but produces image-specific findings)
  - Unexpected dimensions (e.g. a 999x1 image embedded in a "favicon")
  - Corrupted image data
  - Inconsistent representations of the same icon
  - Unusual aspect ratios
"""

from __future__ import annotations

import io
import re
from collections import Counter
from typing import Optional

from ..core.models import Confidence, DetectionLevel, Finding, Severity
from ..parsers.ico import IcoParseResult

try:
    from PIL import Image
except Exception:  # pragma: no cover
    Image = None  # type: ignore


UNUSUAL_DIMS = {
    (1, 1), (0, 0),
}
COMMON_FAVICON_DIMS = {16, 32, 48, 64, 128, 180, 192, 256, 512, 1024}


def analyze(parse_result: Optional[IcoParseResult]) -> tuple[dict, list[Finding]]:
    findings: list[Finding] = []
    per_resource: list[dict] = []

    if parse_result is None:
        return {"per_resource": [], "note": "Not an ICO container"}, findings

    if Image is None:
        return {"per_resource": [], "note": "Pillow unavailable"}, findings

    decoded: list[dict] = []
    for rec in parse_result.resources:
        info: dict = {"index": rec.index, "kind": rec.kind, "declared_size": (rec.width, rec.height)}
        try:
            blob = rec.data
            if rec.kind == "bmp":
                blob = _wrap_dib_as_bmp(blob)
            img = Image.open(io.BytesIO(blob))
            img.load()
            info["format"] = img.format
            info["mode"] = img.mode
            info["actual_size"] = img.size
            info["aspect_ratio"] = round(img.size[0] / img.size[1], 3) if img.size[1] else None
            info["has_transparency"] = "A" in img.mode or "transparency" in img.info
            info["unique_colors"] = _unique_color_count(img)
            # Decoded pixel hash for visual duplicate detection
            info["decoded_pixel_hash"] = _pixel_hash(img)
        except Exception as e:
            # Drop object reprs ("<_io.BytesIO object at 0x7f...>") so output is deterministic
            # and Pillow's buffer-dependent "(N bytes not processed)" suffix.
            e = re.sub(r" ?<[^<>]* at 0x[0-9a-fA-F]+>", "", str(e))
            e = re.sub(r" \(\d+ bytes not processed\)", "", e)
            info["decode_error"] = e
            findings.append(Finding(
                analyzer="image_analysis",
                finding_type="decode_failure",
                description=(
                    f"Resource {rec.index} ({rec.kind}) failed to decode with "
                    f"Pillow: {e}. Corrupted image data or a non-image payload "
                    f"disguised as an icon entry is a strong anomaly."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                detection=DetectionLevel.SUSPICIOUS,
                resource_index=rec.index,
                offset=rec.offset,
                length=rec.length,
                evidence=[f"error={e}"],
                recommendation="Carve the resource and identify its true format.",
                tags=["image", "decode", "corruption"],
            ))
            decoded.append(info)
            per_resource.append(info)
            continue

        # Dimension cross-check
        if img.size != (rec.width, rec.height):
            findings.append(Finding(
                analyzer="image_analysis",
                finding_type="dimension_mismatch",
                description=(
                    f"Resource {rec.index}: directory says {(rec.width, rec.height)}, "
                    f"decoded image is {img.size}. May be benign for BMP (mask double) "
                    f"but warrants review."
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                detection=DetectionLevel.DETECTED,
                resource_index=rec.index,
                evidence=[f"declared={(rec.width, rec.height)}", f"decoded={img.size}"],
                tags=["image", "dimensions"],
            ))

        # Unusual dimensions
        w, h = img.size
        if (w, h) in UNUSUAL_DIMS or w == 0 or h == 0 or w > 4096 or h > 4096:
            findings.append(Finding(
                analyzer="image_analysis",
                finding_type="unusual_dimensions",
                description=(
                    f"Resource {rec.index}: unusual dimensions {w}x{h}. "
                    f"Favicons typically range 16..256; unusual sizes may "
                    f"signal an atypical payload."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                detection=DetectionLevel.SUSPICIOUS,
                resource_index=rec.index,
                evidence=[f"size={w}x{h}"],
                tags=["image", "dimensions"],
            ))

        # Extreme aspect ratio
        if info["aspect_ratio"] is not None and (info["aspect_ratio"] > 4 or info["aspect_ratio"] < 0.25):
            findings.append(Finding(
                analyzer="image_analysis",
                finding_type="extreme_aspect_ratio",
                description=(
                    f"Resource {rec.index}: aspect ratio {info['aspect_ratio']} "
                    f"is extreme. A legitimate favicon is square or near-square."
                ),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                detection=DetectionLevel.SUSPICIOUS,
                resource_index=rec.index,
                evidence=[f"aspect={info['aspect_ratio']}"],
                tags=["image", "aspect"],
            ))

        decoded.append(info)
        per_resource.append(info)

    # Cross-resource duplicate pixel hash
    by_pixel: dict[str, list[int]] = {}
    for d in decoded:
        h = d.get("decoded_pixel_hash")
        if h:
            by_pixel.setdefault(h, []).append(d["index"])
    for h, idxs in by_pixel.items():
        if len(idxs) >= 2:
            findings.append(Finding(
                analyzer="image_analysis",
                finding_type="visual_duplicate",
                description=(
                    f"Resources {idxs} decode to identical pixels (pixel hash match). "
                    f"Duplicate visual content with differing bytes can hide "
                    f"payload in the byte differences."
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                detection=DetectionLevel.DETECTED,
                evidence=[f"pixel_hash={h}", f"resources={idxs}"],
                tags=["image", "duplicate"],
            ))

    # Identify "main" representation absent / only unusual sizes
    all_sizes = [d["actual_size"][0] for d in decoded if d.get("actual_size")]
    if all_sizes and not any(s in COMMON_FAVICON_DIMS for s in all_sizes):
        findings.append(Finding(
            analyzer="image_analysis",
            finding_type="no_standard_favicon_size",
            description=(
                f"None of the embedded images use a standard favicon size "
                f"({sorted(COMMON_FAVICON_DIMS)}). Got: {all_sizes}."
            ),
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            detection=DetectionLevel.HEURISTIC,
            evidence=[f"sizes={all_sizes}"],
            tags=["image", "dimensions"],
        ))

    return {"per_resource": per_resource}, findings


def _unique_color_count(img) -> int:
    try:
        rgb = img.convert("RGB")
        # Sample to avoid 64MP images
        w, h = rgb.size
        if w * h > 1_000_000:
            rgb = rgb.resize((1024, 1024))
        return len(Counter(rgb.getdata(maxcolors=1_000_000)))
    except Exception:
        return 0


def _wrap_dib_as_bmp(dib: bytes) -> bytes:
    """Wrap a bare BMP DIB (BITMAPINFOHEADER + pixels) in a 14-byte BMP
    file header so Pillow can decode it as a standalone BMP. ICO resources
    store the DIB directly (no 'BM' file header) and use a *doubled*
    biHeight to encode the AND mask; Pillow's BMP decoder expects the
    real height, so we halve it. We also drop any trailing AND-mask bytes
    since 32-bit ICOs use alpha for transparency and the mask is
    redundant (Pillow rejects it as trailing data).
    """
    import struct
    if not dib or len(dib) < 12:
        return dib
    dib_size = struct.unpack_from("<I", dib, 0)[0]
    height = struct.unpack_from("<i", dib, 8)[0]
    bit_depth = struct.unpack_from("<H", dib, 14)[0] if len(dib) >= 16 else 32
    real_height = abs(height) // 2 if height != 0 else height
    # Rebuild the DIB header with corrected height
    new_dib = bytearray(dib[:8])
    new_dib += struct.pack("<i", real_height)
    new_dib += dib[12:]
    # If 32-bit, the AND mask (if present) is redundant — strip it.
    # Mask size = real_height * ((width + 7) // 8). Compute and truncate.
    if bit_depth == 32 and dib_size >= 40:
        width = struct.unpack_from("<i", dib, 4)[0]
        row_bytes = (width + 7) // 8
        mask_size = real_height * row_bytes
        xor_size = real_height * width * 4
        expected = dib_size + xor_size  # header + XOR pixels
        if len(new_dib) > expected:
            new_dib = new_dib[:expected]
        # Also blank biSizeImage to let Pillow compute it
        struct.pack_into("<I", new_dib, 20, xor_size)
    pixel_offset = 14 + dib_size
    file_header = struct.pack("<2sIHHI", b"BM", 14 + len(new_dib), 0, 0, pixel_offset)
    return file_header + bytes(new_dib)


def _pixel_hash(img) -> str:
    import hashlib
    try:
        rgb = img.convert("RGB")
        w, h = rgb.size
        if w * h > 1_000_000:
            rgb = rgb.resize((256, 256))
        return hashlib.sha256(rgb.tobytes()).hexdigest()
    except Exception:
        return ""
