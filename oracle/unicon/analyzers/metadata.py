"""Metadata and artifact extraction.

Extracts PNG ancillary chunks, EXIF-like data, embedded textual
metadata, software signatures, and compression artifacts from each
resource, plus the file-level identity metadata.

We delegate to Pillow's `info`/`getexif()` where it makes sense, but
also walk the chunks ourselves to surface anomalies (Pillow silently
ignores unknown chunks).
"""

from __future__ import annotations

import io
from typing import Optional

from ..core.models import Confidence, DetectionLevel, Finding, Severity
from ..parsers.ico import IcoParseResult
from ..parsers.png import parse_png

try:
    from PIL import Image
except Exception:  # pragma: no cover
    Image = None  # type: ignore


def analyze(parse_result: Optional[IcoParseResult]) -> tuple[dict, list[Finding]]:
    findings: list[Finding] = []
    per_resource: list[dict] = []

    if parse_result is None:
        return {"per_resource": [], "note": "Not an ICO container"}, findings

    for rec in parse_result.resources:
        meta = _extract_resource_metadata(rec, findings)
        per_resource.append(meta)

    return {"per_resource": per_resource}, findings


def _extract_resource_metadata(rec, findings) -> dict:
    out = {"index": rec.index, "kind": rec.kind}

    # PNG chunk walk
    if rec.kind == "png":
        png = parse_png(rec.data, base_offset=rec.offset)
        out["png"] = {
            "ihdr": png.ihdr,
            "chunk_count": len(png.chunks),
            "chunk_names": [c.name for c in png.chunks],
            "trailing_bytes": png.trailing_bytes,
            "text_chunks": png.text_chunks,
            "anomalies": png.anomalies,
        }
        # Surface notable chunks
        notable = {"tEXt", "zTXt", "iTXt", "eXIf", "iCCP", "pHYs", "sRGB",
                   "gAMA", "cHRM", "bKGD", "tRNS", "acTL", "fcTL", "fdAT"}
        for c in png.chunks:
            if c.name in notable:
                findings.append(Finding(
                    analyzer="metadata",
                    finding_type="png_ancillary_chunk",
                    description=(
                        f"Resource {rec.index} contains PNG ancillary chunk "
                        f"'{c.name}' at 0x{c.offset:X} (length {c.length}). "
                        f"Ancillary chunks are normal but occasionally abused "
                        f"to smuggle data."
                    ),
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.VERY_HIGH,
                    detection=DetectionLevel.DETECTED,
                    resource_index=rec.index,
                    offset=c.offset,
                    length=c.length,
                    evidence=[f"chunk={c.name}", f"crc_ok={c.crc_ok}"],
                    tags=["metadata", "png", c.name],
                ))
            if not c.crc_ok:
                findings.append(Finding(
                    analyzer="metadata",
                    finding_type="png_bad_crc",
                    description=(
                        f"PNG chunk '{c.name}' at 0x{c.offset:X} in resource "
                        f"{rec.index} has an invalid CRC. Tampering or a buggy "
                        f"encoder are the usual causes."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.VERY_HIGH,
                    detection=DetectionLevel.DETECTED,
                    resource_index=rec.index,
                    offset=c.offset,
                    length=c.length,
                    evidence=[f"chunk={c.name}"],
                    tags=["metadata", "png", "crc"],
                ))
        if png.text_chunks:
            for tc in png.text_chunks:
                # If a text chunk value contains URL/script material, flag
                if any(tok in tc["value"] for tok in ("http://", "https://", "<script", "eval(", "powershell")):
                    findings.append(Finding(
                        analyzer="metadata",
                        finding_type="png_text_chunk_suspicious",
                        description=(
                            f"PNG text chunk '{tc['key']}' in resource {rec.index} "
                            f"contains script/URL-like material: {tc['value'][:120]!r}"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        detection=DetectionLevel.SUSPICIOUS,
                        resource_index=rec.index,
                        evidence=[f"key={tc['key']}", f"value={tc['value'][:256]!r}"],
                        tags=["metadata", "png", "text"],
                    ))

    # BMP header metadata
    if rec.kind == "bmp":
        from ..parsers.bmp import parse_bmp_dib
        bmp = parse_bmp_dib(rec.data, base_offset=rec.offset)
        out["bmp"] = {
            "width": bmp.width, "height": bmp.height,
            "real_height": bmp.real_height, "bit_depth": bmp.bit_depth,
            "compression": bmp.compression, "colors_used": bmp.colors_used,
            "header_size": bmp.header_size, "anomalies": bmp.anomalies,
        }
        for a in bmp.anomalies:
            findings.append(Finding(
                analyzer="metadata",
                finding_type="bmp_anomaly",
                description=f"Resource {rec.index} BMP: {a}",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                detection=DetectionLevel.SUSPICIOUS,
                resource_index=rec.index,
                evidence=[a],
                tags=["metadata", "bmp"],
            ))

    # Pillow-level metadata (EXIF, software, etc.)
    if Image is not None and rec.data:
        try:
            img = Image.open(io.BytesIO(rec.data))
            out["pillow"] = {
                "format": img.format,
                "mode": img.mode,
                "size": img.size,
                "info_keys": list(img.info.keys()) if hasattr(img, "info") else [],
                "info": {k: (v.decode("utf-8", errors="replace") if isinstance(v, bytes) else
                             (str(v) if not isinstance(v, (int, float, str, bool)) else v))
                         for k, v in (img.info.items() if hasattr(img, "info") else [])
                         if isinstance(v, (bytes, str, int, float, bool))},
            }
            # EXIF
            try:
                exif = img.getexif()
                if exif:
                    out["pillow"]["exif"] = {tag: str(val) for tag, val in exif.items()}
            except Exception:
                pass
        except Exception as e:
            out["pillow_error"] = str(e)

    return out
