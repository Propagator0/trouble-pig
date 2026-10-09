"""Correlation stage.

Looks across all findings and identifies *patterns* of findings that
together paint a stronger picture than any single finding alone:

  - Trailing bytes + high entropy + appended signature => smuggled payload
  - Visually identical resources + byte differences + LSB signal => stego
  - Multiple script fragments + base64 + URL => dropper pattern
  - CRC error + dimension mismatch + byte-level near-duplicate => tampered

Correlation produces *correlation notes* (human-readable) plus upgraded
confidence/severity on the underlying findings when warranted.
"""

from __future__ import annotations

from typing import Optional

from ..core.models import Confidence, DetectionLevel, Finding, Severity


def correlate(findings: list[Finding], entropy: dict, strings: dict,
              embedded: dict) -> tuple[list[str], list[Finding]]:
    notes: list[str] = []
    new_findings: list[Finding] = []

    def has(analyzer: str, ftype: str) -> bool:
        return any(f.analyzer == analyzer and f.finding_type == ftype for f in findings)

    # Pattern 1: appended payload
    appended_structural = has("identification", "trailing_data") or any(
        "trailing" in f.tags for f in findings
    )
    high_entropy_trailing = entropy.get("trailing_entropy") is not None and \
        (entropy["trailing_entropy"] or 0) >= 6.5
    appended_sig = has("signatures", "embedded_signature") and any(
        "appended" in (f.tags or []) or f.offset and f.offset > 0 and f.offset > 0
        for f in findings if f.analyzer == "signatures"
    )
    if appended_structural and high_entropy_trailing:
        notes.append(
            "CORRELATION: trailing bytes are both structurally anomalous and "
            "high-entropy. This is the textbook signature of an appended, "
            "likely encrypted/compressed payload."
        )
        new_findings.append(Finding(
            analyzer="correlation",
            finding_type="appended_payload_pattern",
            description=(
                "Trailing bytes are both structurally unaccounted for and "
                "high-entropy — strong indication of an appended payload."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            detection=DetectionLevel.SUSPICIOUS,
            evidence=["trailing+entropy correlation"],
            recommendation="Carve trailing bytes; carve signature hits; analyse in isolation.",
            tags=["correlation", "appended", "payload"],
        ))
    elif appended_structural and appended_sig:
        notes.append(
            "CORRELATION: trailing bytes contain a recognized container "
            "signature. Treat as polyglot."
        )
        new_findings.append(Finding(
            analyzer="correlation",
            finding_type="polyglot_pattern",
            description=(
                "Trailing bytes contain a recognized container signature — "
                "the file is a likely polyglot."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            detection=DetectionLevel.SUSPICIOUS,
            evidence=["trailing+signature correlation"],
            recommendation="Inspect as a polyglot; test with the secondary format's parser.",
            tags=["correlation", "polyglot"],
        ))

    # Pattern 2: stego candidate
    near_dup = has("hashing", "visually_identical_bytes_differ")
    lsb_signal = has("steganography", "lsb_uniformity") or has("steganography", "channel_entropy_asymmetry")
    if near_dup and lsb_signal:
        notes.append(
            "CORRELATION: a near-duplicate resource (visually identical, "
            "byte-different) coexists with a steganographic signal. This is "
            "consistent with LSB or channel-based data hiding."
        )
        new_findings.append(Finding(
            analyzer="correlation",
            finding_type="stego_pattern",
            description="Near-duplicate resource + stego heuristic signal — consistent with data hiding.",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            detection=DetectionLevel.HEURISTIC,
            evidence=["near_duplicate+lsb correlation"],
            recommendation="Extract LSB planes from both resources and diff.",
            tags=["correlation", "steganography"],
        ))

    # Pattern 3: dropper pattern
    scripts = embedded.get("script_fragments", {})
    n_scripts = sum(scripts.values())
    has_url = any(f.finding_type == "url_strings" for f in findings)
    has_b64 = any(f.finding_type == "base64_strings" for f in findings) or \
              any(f.finding_type == "base64_block" for f in findings)
    if n_scripts >= 2 and (has_url or has_b64):
        notes.append(
            "CORRELATION: multiple script fragments coexist with URL/base64 "
            "indicators — dropper/loader pattern."
        )
        new_findings.append(Finding(
            analyzer="correlation",
            finding_type="dropper_pattern",
            description="Multiple script fragments + URL/base64 indicators — dropper/loader pattern.",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            detection=DetectionLevel.SUSPICIOUS,
            evidence=[f"scripts={n_scripts}", f"url={has_url}", f"base64={has_b64}"],
            recommendation="Decode base64; trace URLs; analyse script flow.",
            tags=["correlation", "dropper"],
        ))

    # Pattern 4: tampered icon (CRC errors + dimension mismatch + baseline mismatch)
    bad_crc = has("metadata", "png_bad_crc")
    dim_mismatch = has("image_analysis", "dimension_mismatch")
    baseline_mismatch = has("hashing", "baseline_mismatch")
    if (bad_crc + dim_mismatch + baseline_mismatch) >= 2:
        notes.append(
            "CORRELATION: multiple tamper indicators (bad CRC / dimension "
            "mismatch / baseline mismatch) co-occur — file appears modified."
        )
        new_findings.append(Finding(
            analyzer="correlation",
            finding_type="tamper_pattern",
            description="Multiple tamper indicators co-occur — file appears modified.",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            detection=DetectionLevel.SUSPICIOUS,
            evidence=[f"bad_crc={bad_crc}", f"dim_mismatch={dim_mismatch}",
                      f"baseline_mismatch={baseline_mismatch}"],
            tags=["correlation", "tamper"],
        ))

    if not notes:
        notes.append(
            "CORRELATION: no high-confidence cross-analyzer patterns observed. "
            "This does not mean the file is clean — only that no single "
            "compound indicator fired."
        )

    return notes, new_findings
