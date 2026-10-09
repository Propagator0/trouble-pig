/**
 * engine/src/analyzers/indicators.ts
 * Port of oracle/unicon/analyzers/indicators.py
 * Hash/string IOC matching. YARA is stubbed (not available in browser).
 */

import type { Finding, EngineConfig } from "../types.js";
import { makeFinding } from "./finding-factory.js";

export function analyzeIndicators(
  data: Uint8Array,
  fileHashes: Record<string, string | null | undefined>,
  _stringsSummary: Record<string, unknown>,
  cfg: EngineConfig
): { result: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  const hashMatches: Array<{ ioc_type: "hash"; algo: string; value: string }> = [];
  const stringMatches: Array<{ ioc_type: "string"; value: string }> = [];

  // Hash IOCs
  if (cfg.iocHashes.size > 0) {
    for (const [algo, actual] of Object.entries(fileHashes)) {
      if (!actual) continue;
      const key = `${algo}:${actual.toLowerCase()}`;
      if (cfg.iocHashes.has(key) || cfg.iocHashes.has(actual.toLowerCase())) {
        hashMatches.push({ ioc_type: "hash", algo, value: actual });
        findings.push(
          makeFinding("indicators", "hash_ioc_match", {
            description: `File's ${algo} hash matches a known-bad indicator: ${actual}`,
            severity: "Critical",
            confidence: "Very High",
            detection: "detected",
            evidence: [`${algo}=${actual}`],
            recommendation: "Quarantine and escalate per incident-response policy.",
            tags: ["ioc", "hash", algo],
          })
        );
      }
    }
  }

  // String IOCs
  if (cfg.iocStrings.length > 0) {
    const dataLow = new TextDecoder("latin1").decode(data).toLowerCase();
    for (const needle of cfg.iocStrings) {
      if (dataLow.includes(needle.toLowerCase())) {
        stringMatches.push({ ioc_type: "string", value: needle });
        findings.push(
          makeFinding("indicators", "string_ioc_match", {
            description: `File contains known-bad string indicator: '${needle}'`,
            severity: "High",
            confidence: "High",
            detection: "detected",
            evidence: [`pattern=${needle}`],
            recommendation: "Correlate with surrounding context and escalate.",
            tags: ["ioc", "string"],
          })
        );
      }
    }
  }

  // Same shape as the oracle: {checked: [{type, count}], matches: [{ioc_type, ...}]}
  const checked: Array<{ type: string; count: number }> = [];
  if (cfg.iocHashes.size > 0) checked.push({ type: "hash_iocs", count: cfg.iocHashes.size });
  if (cfg.iocStrings.length > 0) checked.push({ type: "string_iocs", count: cfg.iocStrings.length });

  return {
    result: {
      checked,
      matches: [...hashMatches, ...stringMatches],
    },
    findings,
  };
}
