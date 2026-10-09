/**
 * engine/src/analyzers/risk.ts
 * Port of oracle/unicon/analyzers/risk.py
 */

import type { Finding, EngineConfig } from "../types.js";

const CONF_WEIGHT: Record<string, number> = {
  "Very High": 1.0,
  "High": 0.85,
  "Medium": 0.65,
  "Low": 0.4,
  "None": 0.2,
};

export function assess(
  findings: Finding[],
  cfg: EngineConfig
): Record<string, unknown> {
  const bySev: Record<string, number> = {};
  const byAnalyzer: Record<string, Record<string, number>> = {};
  let totalScore = 0;
  let confidenceWeighted = 0;

  for (const f of findings) {
    bySev[f.severity] = (bySev[f.severity] ?? 0) + 1;
    byAnalyzer[f.analyzer] ??= {};
    byAnalyzer[f.analyzer][f.severity] = (byAnalyzer[f.analyzer][f.severity] ?? 0) + 1;
    const w = cfg.riskWeights[f.severity] ?? 1;
    const cw = CONF_WEIGHT[f.confidence] ?? 0.65;
    totalScore += w;
    confidenceWeighted += w * cw;
  }

  const ORDER = ["Critical", "High", "Medium", "Low", "Informational"];
  let topSev = "Informational";
  for (const sev of ORDER) {
    if (bySev[sev]) { topSev = sev; break; }
  }

  if (totalScore >= 80 && topSev !== "Critical") topSev = "Critical";
  else if (totalScore >= 40 && topSev === "Low") topSev = "High";
  else if (totalScore >= 20 && topSev === "Informational") topSev = "Medium";

  return {
    overall_severity: topSev,
    weighted_score: totalScore,
    confidence_weighted_score: Math.round(confidenceWeighted * 100) / 100,
    findings_by_severity: bySev,
    findings_by_analyzer: byAnalyzer,
    total_findings: findings.length,
    narrative: narrative(topSev, findings),
  };
}

function narrative(topSev: string, findings: Finding[]): string {
  const nCrit = findings.filter(f => f.severity === "Critical").length;
  const nHigh = findings.filter(f => f.severity === "High").length;
  const nMed  = findings.filter(f => f.severity === "Medium").length;
  const nLow  = findings.filter(f => f.severity === "Low").length;
  const nInfo = findings.filter(f => f.severity === "Informational").length;

  const head = topSev === "Critical"
    ? "CRITICAL risk: at least one finding meets the highest severity threshold. Treat the file as hostile until proven otherwise."
    : topSev === "High"
    ? "HIGH risk: one or more findings indicate significant anomalies. Investigate before rendering or distributing."
    : topSev === "Medium"
    ? "MEDIUM risk: several findings warrant analyst attention. Not immediately harmful but worth a closer look."
    : topSev === "Low"
    ? "LOW risk: minor anomalies detected. Likely benign but review the findings to be sure."
    : "INFORMATIONAL: no findings above the informational threshold. Absence of findings is NOT proof of safety — UNICON's heuristics are not exhaustive.";

  const body = `Distribution: ${nCrit} critical, ${nHigh} high, ${nMed} medium, ${nLow} low, ${nInfo} informational findings.`;
  const caveat = "Remember: hashes establish equality with a reference, not authenticity. Heuristics are heuristics. A clean report is not a clean bill of health.";
  return `${head} ${body} ${caveat}`;
}
