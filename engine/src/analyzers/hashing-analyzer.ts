/**
 * engine/src/analyzers/hashing-analyzer.ts
 * Port of oracle/unicon/analyzers/hashing.py
 * File + per-resource cryptographic hashing.
 */

import type { Finding, HashSet, ResourceRecord, EngineConfig } from "../types.js";
import { computeHashes } from "./hashes.js";
import { makeFinding } from "./finding-factory.js";

export async function analyzeHashes(
  data: Uint8Array,
  parseResult: {
    resources: Array<ResourceRecord & { data: Uint8Array }>;
  } | null,
  cfg: EngineConfig,
  baseline?: Record<string, string>
): Promise<{
  fileHashes: HashSet;
  findings: Finding[];
  resourceRecords: Array<ResourceRecord & { data: Uint8Array }>;
}> {
  const findings: Finding[] = [];
  const fileHashes = await computeHashes(data, cfg.hashAlgorithms);

  const resourceRecords: Array<ResourceRecord & { data: Uint8Array }> = [];

  if (parseResult) {
    for (const rec of parseResult.resources) {
      const hashes = rec.data.length ? await computeHashes(rec.data, cfg.hashAlgorithms) : {};
      rec.hashes = hashes;
      rec.perceived_hashes = {};  // pixel-decode deferred
      resourceRecords.push(rec);
    }
  }

  // Baseline comparison
  if (baseline) {
    for (const [algo, expected] of Object.entries(baseline)) {
      const actual = (fileHashes as Record<string, string | null | undefined>)[algo];
      if (!actual) continue;
      if (expected.toLowerCase() === actual.toLowerCase()) {
        findings.push(
          makeFinding("hashing", "baseline_match", {
            description:
              `File's ${algo} hash matches the supplied reference. ` +
              `This establishes byte-for-byte equality with the reference, NOT authenticity.`,
            severity: "Informational",
            confidence: "Very High",
            detection: "detected",
            evidence: [`${algo}=${actual}`, `reference=${expected}`],
            recommendation: "Use the match to confirm provenance only if you trust the reference source.",
            tags: ["baseline", "integrity"],
          })
        );
      } else {
        findings.push(
          makeFinding("hashing", "baseline_mismatch", {
            description:
              `File's ${algo} hash differs from the supplied reference. ` +
              `The file is NOT byte-identical to the reference.`,
            severity: "High",
            confidence: "Very High",
            detection: "detected",
            evidence: [`${algo}=${actual}`, `reference=${expected}`],
            recommendation: "Investigate the divergence; assume the file has been modified.",
            tags: ["baseline", "integrity", "tamper"],
          })
        );
      }
    }
  }

  // Duplicate byte detection across resources
  const seenSha: Map<string, number> = new Map();
  for (const rec of resourceRecords) {
    const h = rec.hashes?.sha256;
    if (!h) continue;
    if (seenSha.has(h)) {
      findings.push(
        makeFinding("hashing", "duplicate_resource_bytes", {
          description:
            `Resource ${rec.index} is byte-identical to resource ${seenSha.get(h)} (sha256 match). ` +
            `Duplicate resources are legal but unusual and can mask payload smuggling.`,
          severity: "Low",
          confidence: "Very High",
          detection: "detected",
          resource_index: rec.index,
          evidence: [`sha256=${h}`, `matches resource ${seenSha.get(h)}`],
          tags: ["duplicate"],
        })
      );
    } else {
      seenSha.set(h, rec.index);
    }
  }

  return { fileHashes, findings, resourceRecords };
}
