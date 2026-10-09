"""Indicator matching (offline only).

Supports three analyst-supplied indicator sources:

  1. Hash IOC list — one digest per line (# comments and blanks ignored)
  2. String IOC list — one literal/substring per line (anchored by `^` or
     `$` if analyst wants start/end anchoring)
  3. YARA rules — if `yara-python` is installed; otherwise silently
     skipped with an informational finding

No network access is ever performed. UNICON never "phones home". If the
analyst wants reputation lookups, they bring the data.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..config import Config
from ..core.models import Confidence, DetectionLevel, Finding, Severity


def analyze(data: bytes, file_hashes: dict[str, str], strings_summary: dict,
             cfg: Config) -> tuple[dict, list[Finding]]:
    findings: list[Finding] = []
    out: dict = {"checked": [], "matches": []}

    # Hash IOCs
    if cfg.ioc_hashes_file:
        ioc_hashes = _load_hash_iocs(cfg.ioc_hashes_file)
        out["checked"].append({"type": "hash_iocs", "count": len(ioc_hashes)})
        for algo, expected in ioc_hashes:
            actual = file_hashes.get(algo.lower())
            if actual and actual.lower() == expected.lower():
                findings.append(Finding(
                    analyzer="indicators",
                    finding_type="hash_ioc_match",
                    description=(
                        f"File's {algo} hash matches a known-bad indicator: {expected}"
                    ),
                    severity=Severity.CRITICAL,
                    confidence=Confidence.VERY_HIGH,
                    detection=DetectionLevel.DETECTED,
                    evidence=[f"{algo}={actual}", f"ioc={expected}"],
                    recommendation="Quarantine and escalate per incident-response policy.",
                    tags=["ioc", "hash", algo.lower()],
                ))
                out["matches"].append({"ioc_type": "hash", "algo": algo, "value": expected})

    # String IOCs
    if cfg.ioc_strings_file:
        ioc_strings = _load_string_iocs(cfg.ioc_strings_file)
        out["checked"].append({"type": "string_iocs", "count": len(ioc_strings)})
        data_lower = data.lower()
        for pat in ioc_strings:
            needle, anchored = pat
            needle_bytes = needle.encode("utf-8", errors="ignore").lower()
            if needle_bytes and needle_bytes in data_lower:
                findings.append(Finding(
                    analyzer="indicators",
                    finding_type="string_ioc_match",
                    description=f"File contains known-bad string indicator: {needle!r}",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    detection=DetectionLevel.DETECTED,
                    evidence=[f"pattern={needle!r}", f"anchored={anchored}"],
                    recommendation="Correlate with surrounding context and escalate.",
                    tags=["ioc", "string"],
                ))
                out["matches"].append({"ioc_type": "string", "value": needle})

    # YARA rules
    if cfg.yara_rules_file:
        try:
            import yara  # type: ignore
        except ImportError:
            findings.append(Finding(
                analyzer="indicators",
                finding_type="yara_unavailable",
                description=(
                    "YARA rules file provided but yara-python is not installed. "
                    "Install via `pip install yara-python` to enable YARA matching."
                ),
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.VERY_HIGH,
                detection=DetectionLevel.NOT_DETECTED,
                tags=["yara", "optional"],
            ))
        else:
            try:
                rules = yara.compile(filepath=cfg.yara_rules_file)
                matches = rules.match(data=data)
                out["checked"].append({"type": "yara", "count": len(matches)})
                for m in matches:
                    findings.append(Finding(
                        analyzer="indicators",
                        finding_type="yara_match",
                        description=f"YARA rule '{m.rule}' matched.",
                        severity=Severity.HIGH,
                        confidence=Confidence.VERY_HIGH,
                        detection=DetectionLevel.DETECTED,
                        evidence=[f"rule={m.rule}", f"tags={getattr(m, 'tags', [])}",
                                  f"strings={len(getattr(m, 'strings', []))}"],
                        recommendation="Review rule metadata and strings; escalate.",
                        tags=["yara", m.rule],
                    ))
                    out["matches"].append({"ioc_type": "yara", "rule": m.rule})
            except Exception as e:
                findings.append(Finding(
                    analyzer="indicators",
                    finding_type="yara_error",
                    description=f"Failed to compile YARA rules: {e}",
                    severity=Severity.LOW,
                    confidence=Confidence.VERY_HIGH,
                    detection=DetectionLevel.NOT_DETECTED,
                    evidence=[str(e)],
                    tags=["yara", "error"],
                ))

    return out, findings


def _load_hash_iocs(path: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # allow "algo:hash" or "hash" (assume sha256)
        if ":" in line:
            algo, h = line.split(":", 1)
            out.append((algo.strip(), h.strip()))
        else:
            out.append(("sha256", line))
    return out


def _load_string_iocs(path: str) -> list[tuple[str, bool]]:
    out: list[tuple[str, bool]] = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        anchored = line.startswith("^") or line.endswith("$")
        clean = line.lstrip("^").rstrip("$")
        out.append((clean, anchored))
    return out
