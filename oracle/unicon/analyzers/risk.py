"""Risk assessment.

Converts the (potentially large) set of findings into a structured
risk-oriented assessment, deliberately avoiding a binary
"malicious/safe" verdict. We compute:

  - A weighted severity score (configurable weights)
  - An overall risk tier (Informational / Low / Medium / High / Critical)
    based on the maximum severity finding AND the cumulative score
  - A confidence-weighted risk score
  - Category-level breakdown (how much each analyzer contributed)

The score is a *triage signal*, not a verdict. The narrative in the
report makes the philosophy explicit.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from ..config import Config
from ..core.models import Confidence, Finding, Severity


def assess(findings: list[Finding], cfg: Config) -> dict[str, Any]:
    by_sev: dict[str, int] = defaultdict(int)
    by_analyzer: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    total_score = 0
    confidence_weighted = 0.0

    for f in findings:
        sev_label = f.severity.label
        by_sev[sev_label] += 1
        by_analyzer[f.analyzer][sev_label] += 1
        w = cfg.risk_weights.get(sev_label, 1)
        # Weight by confidence: VERY_HIGH=1.0, HIGH=0.8, MEDIUM=0.6, LOW=0.4, NONE=0.2
        conf_w = {Confidence.VERY_HIGH: 1.0, Confidence.HIGH: 0.85,
                  Confidence.MEDIUM: 0.65, Confidence.LOW: 0.4,
                  Confidence.NONE: 0.2}[f.confidence]
        total_score += w
        confidence_weighted += w * conf_w

    # Overall tier: take the highest severity seen, but bump up if the
    # cumulative score is severe enough.
    order = ["Critical", "High", "Medium", "Low", "Informational"]
    top_sev = "Informational"
    for sev in order:
        if by_sev.get(sev):
            top_sev = sev
            break

    # Promote based on cumulative score thresholds (configurable weights).
    if total_score >= 80 and top_sev != "Critical":
        top_sev = "Critical"
    elif total_score >= 40 and top_sev == "Low":
        top_sev = "High"
    elif total_score >= 20 and top_sev == "Informational":
        top_sev = "Medium"

    return {
        "overall_severity": top_sev,
        "weighted_score": total_score,
        "confidence_weighted_score": round(confidence_weighted, 2),
        "findings_by_severity": dict(by_sev),
        "findings_by_analyzer": {a: dict(v) for a, v in by_analyzer.items()},
        "total_findings": len(findings),
        "narrative": _narrative(top_sev, findings),
    }


def _narrative(top_sev: str, findings: list[Finding]) -> str:
    n_crit = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    n_high = sum(1 for f in findings if f.severity == Severity.HIGH)
    n_med = sum(1 for f in findings if f.severity == Severity.MEDIUM)
    n_low = sum(1 for f in findings if f.severity == Severity.LOW)
    n_info = sum(1 for f in findings if f.severity == Severity.INFORMATIONAL)

    if top_sev == "Critical":
        head = ("CRITICAL risk: at least one finding meets the highest "
                "severity threshold. Treat the file as hostile until proven "
                "otherwise.")
    elif top_sev == "High":
        head = ("HIGH risk: one or more findings indicate significant "
                "anomalies. Investigate before rendering or distributing.")
    elif top_sev == "Medium":
        head = ("MEDIUM risk: several findings warrant analyst attention. "
                "Not immediately harmful but worth a closer look.")
    elif top_sev == "Low":
        head = ("LOW risk: minor anomalies detected. Likely benign but "
                "review the findings to be sure.")
    else:
        head = ("INFORMATIONAL: no findings above the informational threshold. "
                "Absence of findings is NOT proof of safety — UNICON's heuristics "
                "are not exhaustive.")

    body = (f"Distribution: {n_crit} critical, {n_high} high, {n_med} medium, "
            f"{n_low} low, {n_info} informational findings.")

    caveat = (
        "Remember: hashes establish equality with a reference, not "
        "authenticity. Heuristics are heuristics. A clean report is not a "
        "clean bill of health."
    )
    return f"{head} {body} {caveat}"
