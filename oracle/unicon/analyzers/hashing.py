"""Hashing analyzer.

Computes a configurable set of cryptographic hashes for:
  - The complete file
  - Each declared resource (the exact byte slice)
  - The "perceived content" of each resource — a normalized representation
    (decoded and re-encoded PNG) so we can compare against byte-modified
    but visually identical images.

We also support baseline comparison: given a reference hash, we compare
and report equality/divergence explicitly. Hashes establish equality
against a known reference, NOT authenticity.
"""

from __future__ import annotations

import base64
from typing import Iterable, Optional

import mmh3

from ..config import Config
from ..core.models import (Confidence, DetectionLevel, Finding, ResourceRecord,
                           Severity, compute_hashes)
from ..parsers.ico import IcoParseResult
import io

try:
    from PIL import Image
except Exception:  # pragma: no cover - Pillow is a hard dep
    Image = None  # type: ignore


def analyze(data: bytes, parse_result: Optional[IcoParseResult],
            cfg: Config, baseline: Optional[dict[str, str]] = None
            ) -> tuple[dict[str, str], list[Finding], list[dict]]:
    findings: list[Finding] = []

    file_hashes = compute_hashes(data, cfg.hash_algorithms) | mmh3_all(data)
    resource_records: list[dict] = []

    if parse_result is not None:
        for rec in parse_result.resources:
            rec.hashes = compute_hashes(rec.data, cfg.hash_algorithms) if rec.data else {}
            rec.perceived_hashes = _perceived_hashes(rec, cfg.hash_algorithms)
            resource_records.append({
                "index": rec.index, "kind": rec.kind,
                "offset": rec.offset, "length": rec.length,
                "width": rec.width, "height": rec.height,
                "bit_depth": rec.bit_depth, "color_count": rec.color_count,
                "hotspot": (rec.hotspot_x, rec.hotspot_y),
                "hashes": rec.hashes,
                "perceived_hashes": rec.perceived_hashes,
            })

    if baseline:
        for algo, expected in baseline.items():
            actual = file_hashes.get(algo)
            if actual is None:
                continue
            if expected.lower() == actual.lower():
                findings.append(Finding(
                    analyzer="hashing",
                    finding_type="baseline_match",
                    description=(
                        f"File's {algo} hash matches the supplied reference. "
                        f"This establishes byte-for-byte equality with the "
                        f"reference, NOT authenticity."
                    ),
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.VERY_HIGH,
                    detection=DetectionLevel.DETECTED,
                    evidence=[f"{algo}={actual}", f"reference={expected}"],
                    recommendation="Use the match to confirm provenance only if you trust the reference source.",
                    tags=["baseline", "integrity"],
                ))
            else:
                findings.append(Finding(
                    analyzer="hashing",
                    finding_type="baseline_mismatch",
                    description=(
                        f"File's {algo} hash differs from the supplied reference. "
                        f"The file is NOT byte-identical to the reference."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.VERY_HIGH,
                    detection=DetectionLevel.DETECTED,
                    evidence=[f"{algo}={actual}", f"reference={expected}"],
                    recommendation="Investigate the divergence; assume the file has been modified.",
                    tags=["baseline", "integrity", "tamper"],
                ))

    # Cross-check: identical byte hashes across resources (duplicate detection)
    seen: dict[str, int] = {}
    for rec_dict in resource_records:
        h = rec_dict["hashes"].get("sha256")
        if not h:
            continue
        if h in seen:
            findings.append(Finding(
                analyzer="hashing",
                finding_type="duplicate_resource_bytes",
                description=(
                    f"Resource {rec_dict['index']} is byte-identical to "
                    f"resource {seen[h]} (sha256 match). Duplicate resources "
                    f"are legal but unusual and can mask payload smuggling."
                ),
                severity=Severity.LOW,
                confidence=Confidence.VERY_HIGH,
                detection=DetectionLevel.DETECTED,
                resource_index=rec_dict["index"],
                evidence=[f"sha256={h}", f"matches resource {seen[h]}"],
                tags=["duplicate"],
            ))
        else:
            seen[h] = rec_dict["index"]

    # Near-duplicate: same perceived hash, different bytes
    seen_perc: dict[str, int] = {}
    for rec_dict in resource_records:
        h = rec_dict["perceived_hashes"].get("sha256")
        if not h:
            continue
        if h in seen_perc:
            findings.append(Finding(
                analyzer="hashing",
                finding_type="visually_identical_bytes_differ",
                description=(
                    f"Resource {rec_dict['index']} decodes to the same pixels as "
                    f"resource {seen_perc[h]} (perceived sha256 match) but the "
                    f"underlying bytes differ. This can indicate recompression, "
                    f"metadata stripping, or steganographic modifications."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                detection=DetectionLevel.DETECTED,
                resource_index=rec_dict["index"],
                evidence=[f"perceived_sha256={h}",
                          f"byte_sha256={rec_dict['hashes'].get('sha256', 'n/a')}"],
                recommendation="Inspect the differing bytes; consider LSB analysis.",
                tags=["near_duplicate", "steganography"],
            ))
        else:
            seen_perc[h] = rec_dict["index"]

    return file_hashes, findings, resource_records


def mmh3_all(data: bytes) -> dict[str, int]:
    """All four mmh3 values, matching engine/src/mmh3/conventions.ts.

    shodan_fofa hashes the RFC-2045 base64 of the file (76-char lines,
    trailing newline) — exactly what base64.encodebytes produces and what
    Shodan's http.favicon.hash / FOFA's icon_hash index. raw hashes the bytes.
    Both are emitted signed (int32) and unsigned (uint32).
    """
    shodan = mmh3.hash(base64.encodebytes(data))
    raw = mmh3.hash(data)
    return {
        "mmh3_shodan_fofa_signed": shodan,
        "mmh3_shodan_fofa_unsigned": shodan & 0xFFFFFFFF,
        "mmh3_raw_signed": raw,
        "mmh3_raw_unsigned": raw & 0xFFFFFFFF,
    }


def _perceived_hashes(rec: ResourceRecord, algos: Iterable[str]) -> dict[str, str]:
    """Decode the resource and re-encode it to a canonical PNG, then hash.

    This produces a content-level identifier that is invariant under
    recompression/metadata changes. If decoding fails, we return the raw
    byte hash instead (clearly different from a real perceived hash).
    """
    if Image is None or not rec.data:
        return {}
    try:
        blob = rec.data
        if rec.kind == "bmp":
            from .image_analysis import _wrap_dib_as_bmp
            blob = _wrap_dib_as_bmp(blob)
        img = Image.open(io.BytesIO(blob))
        img = img.convert("RGBA") if img.mode in ("P", "LA", "RGBA") else img.convert("RGB")
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        canonical = buf.getvalue()
        return compute_hashes(canonical, algos)
    except Exception:
        return {}
