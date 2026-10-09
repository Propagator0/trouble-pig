"""The UNICON analysis pipeline.

Stitches the analyzers together in a deterministic order:

    Input
      → Identification
      → Container Parsing
      → Resource Extraction (already inside the parser)
      → Hashing (file + per-resource)
      → Metadata Analysis
      → Signature / Magic-Byte Scanning
      → String Analysis
      → Entropy Analysis
      → Image Analysis
      → Steganographic Heuristics
      → Indicator / Signature Matching
      → Correlation
      → Risk Assessment
      → Report Generation

Each stage receives the data, the parse result (if any), the config, and
the results of earlier stages. Each stage returns a structured result and
a list of findings. Stages are individually importable and testable.
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Optional

from ..config import Config, default_config
from ..core.models import (Confidence, DetectionLevel, Finding, Report,
                           Severity, now_iso, truncate)
from ..parsers.ico import looks_like_ico, parse_ico
from ..analyzers import (analyze_embedded, analyze_entropy, analyze_hashes,
                         analyze_image, analyze_indicators, analyze_metadata,
                         analyze_stego, analyze_strings, assess, correlate,
                         identify, scan_signatures)
from .. import __version__


def analyze(path: str | Path, cfg: Optional[Config] = None) -> Report:
    cfg = cfg or default_config()
    started = now_iso()
    t0 = time.time()

    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Input file not found: {p}")

    size = p.stat().st_size
    if size > cfg.max_file_bytes:
        raise ValueError(
            f"File size {size} exceeds safety cap of {cfg.max_file_bytes} bytes. "
            f"Raise `max_file_bytes` in config if intentional."
        )
    data = p.read_bytes()

    errors: list[str] = []
    findings: list[Finding] = []

    # 1. Identification
    identity, id_findings = identify(p, data)
    findings.extend(id_findings)

    # 2. Container parsing
    container: dict[str, Any] = {"detected": False, "kind": None}
    parse_result = None
    if looks_like_ico(data):
        try:
            parse_result = parse_ico(data)
            container = {
                "detected": True,
                "kind": "ico" if parse_result.header.type_id == 1 else "cur",
                "header": {
                    "reserved": parse_result.header.reserved,
                    "type": parse_result.header.type_id,
                    "count": parse_result.header.count,
                },
                "anomalies": parse_result.anomalies,
                "gaps": parse_result.gaps,
                "overlaps": parse_result.overlaps,
                "trailing_bytes": parse_result.trailing_bytes,
                "truncated": parse_result.truncated,
            }
            for a in parse_result.anomalies:
                # Distinguish severity by content
                sev = Severity.MEDIUM if any(tok in a.lower() for tok in
                                              ("overlap", "trailing", "out-of-bounds", "past eof")) \
                    else Severity.LOW
                findings.append(Finding(
                    analyzer="container",
                    finding_type="ico_anomaly",
                    description=a,
                    severity=sev,
                    confidence=Confidence.HIGH if "truncated" in a.lower() else Confidence.MEDIUM,
                    detection=DetectionLevel.DETECTED,
                    evidence=[a],
                    tags=["container", "ico"],
                ))
        except Exception as e:
            errors.append(f"ICO parse failure: {e}")
            findings.append(Finding(
                analyzer="container",
                finding_type="parse_error",
                description=f"ICO parser raised: {e}",
                severity=Severity.MEDIUM,
                confidence=Confidence.VERY_HIGH,
                detection=DetectionLevel.DETECTED,
                evidence=[str(e)],
                tags=["container", "error"],
            ))

    # 3. Hashing (file + per-resource)
    baseline = cfg.baseline_hashes.get(str(p))
    file_hashes, hash_findings, resource_records = analyze_hashes(
        data, parse_result, cfg, baseline=baseline)
    findings.extend(hash_findings)

    # 4. Metadata
    try:
        meta_result, meta_findings = analyze_metadata(parse_result)
        findings.extend(meta_findings)
    except Exception as e:
        meta_result = {"error": str(e)}
        errors.append(f"Metadata analyzer error: {e}")

    # 5. Signature scanning
    try:
        sig_hits, sig_findings = scan_signatures(data, step=cfg.magic_scan_step)
        findings.extend(sig_findings)
    except Exception as e:
        sig_hits = []
        errors.append(f"Signature scan error: {e}")

    # 6. String analysis
    try:
        strings_summary, str_findings = analyze_strings(data, cfg)
        findings.extend(str_findings)
    except Exception as e:
        strings_summary = {"error": str(e)}
        errors.append(f"String analyzer error: {e}")

    # 7. Entropy
    try:
        entropy_summary, ent_findings = analyze_entropy(data, parse_result, cfg)
        findings.extend(ent_findings)
        # Merge per-resource entropy into the resource records so the
        # resource table and HTML report can display it.
        ent_by_idx = {pr["index"]: pr["entropy"] for pr in entropy_summary.get("per_resource", [])}
        for rec in resource_records:
            if rec["index"] in ent_by_idx:
                rec["entropy"] = ent_by_idx[rec["index"]]
    except Exception as e:
        entropy_summary = {"error": str(e)}
        errors.append(f"Entropy analyzer error: {e}")

    # 8. Image analysis
    try:
        image_summary, img_findings = analyze_image(parse_result)
        findings.extend(img_findings)
    except Exception as e:
        image_summary = {"error": str(e)}
        errors.append(f"Image analyzer error: {e}")

    # 9. Steganography
    try:
        stego_summary, stego_findings = analyze_stego(data, parse_result, cfg)
        findings.extend(stego_findings)
    except Exception as e:
        stego_summary = {"error": str(e)}
        errors.append(f"Steganography analyzer error: {e}")

    # 10. Embedded content
    try:
        embedded_summary, emb_findings = analyze_embedded(data, parse_result, cfg)
        findings.extend(emb_findings)
    except Exception as e:
        embedded_summary = {"error": str(e)}
        errors.append(f"Embedded-content analyzer error: {e}")

    # 11. Indicators (offline)
    try:
        ind_result, ind_findings = analyze_indicators(data, file_hashes, strings_summary, cfg)
        findings.extend(ind_findings)
    except Exception as e:
        ind_result = {"error": str(e)}
        errors.append(f"Indicator matcher error: {e}")

    # 12. Correlation
    try:
        notes, corr_findings = correlate(findings, entropy_summary, strings_summary,
                                         embedded_summary)
        findings.extend(corr_findings)
    except Exception as e:
        notes = [f"Correlation stage error: {e}"]
        errors.append(f"Correlation error: {e}")

    # 13. Risk assessment
    risk = assess(findings, cfg)

    # 14. Resource extraction (side-effect)
    if cfg.extract_dir and parse_result is not None:
        _extract_resources(parse_result, cfg.extract_dir)

    finished = now_iso()
    duration_ms = int((time.time() - t0) * 1000)

    return Report(
        source=str(p),
        started_at=started,
        finished_at=finished,
        unicon_version=__version__,
        file_identity=identity | {"duration_ms": duration_ms},
        container=container,
        resources=resource_records,
        hashes=file_hashes,
        findings=[f.to_dict() for f in findings],
        signature_hits=[h.to_dict() for h in sig_hits],
        strings_summary=strings_summary,
        entropy=entropy_summary,
        metadata=meta_result,
        steganography=stego_summary,
        image_analysis=image_summary,
        indicators=ind_result,
        risk_assessment=risk,
        correlation_notes=notes,
        config=cfg.to_dict(),
        errors=errors,
    )


def _extract_resources(parse_result, out_dir: str) -> None:
    import os
    os.makedirs(out_dir, exist_ok=True)
    for rec in parse_result.resources:
        ext = "png" if rec.kind == "png" else ("bmp" if rec.kind == "bmp" else "bin")
        with open(os.path.join(out_dir, f"resource_{rec.index:02d}.{ext}"), "wb") as fh:
            fh.write(rec.data)
    if parse_result.trailing_bytes:
        end = (parse_result.resources[-1].offset + parse_result.resources[-1].length
               if parse_result.resources else 6 + parse_result.header.count * 16)
        # Need the data to carve — caller will have already passed data in analyze()
        # For simplicity, we don't carve trailing here (we'd need data); skipped.
