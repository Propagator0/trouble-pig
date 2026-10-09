/**
 * engine/src/analyzers/correlation.ts
 * Port of oracle/unicon/analyzers/correlation.py
 */

import type { Finding } from "../types.js";
import { makeFinding } from "./finding-factory.js";

export function correlate(
  findings: Finding[],
  entropy: Record<string, unknown>,
  strings: Record<string, unknown>,
  embedded: Record<string, unknown>
): { notes: string[]; findings: Finding[] } {
  const notes: string[] = [];
  const newFindings: Finding[] = [];

  function has(analyzer: string, ftype: string) {
    return findings.some(f => f.analyzer === analyzer && f.finding_type === ftype);
  }

  // Pattern 1: appended payload
  const appendedStructural =
    has("identification", "trailing_data") ||
    findings.some(f => f.tags.includes("trailing"));
  const trailingEnt = (entropy.trailing_entropy as number | null) ?? null;
  const highEntropyTrailing = trailingEnt !== null && trailingEnt >= 6.5;
  const appendedSig =
    has("signatures", "embedded_signature") &&
    findings.some(f => f.analyzer === "signatures" && f.offset !== null && f.offset > 0);

  if (appendedStructural && highEntropyTrailing) {
    notes.push(
      "CORRELATION: trailing bytes are both structurally anomalous and high-entropy. " +
      "This is the textbook signature of an appended, likely encrypted/compressed payload."
    );
    newFindings.push(
      makeFinding("correlation", "appended_payload_pattern", {
        description:
          "Trailing bytes are both structurally unaccounted for and high-entropy — " +
          "strong indication of an appended payload.",
        severity: "High",
        confidence: "High",
        detection: "suspicious",
        evidence: ["trailing+entropy correlation"],
        recommendation: "Carve trailing bytes; carve signature hits; analyse in isolation.",
        tags: ["correlation", "appended", "payload"],
      })
    );
  } else if (appendedStructural && appendedSig) {
    notes.push(
      "CORRELATION: trailing bytes contain a recognized container signature. Treat as polyglot."
    );
    newFindings.push(
      makeFinding("correlation", "polyglot_pattern", {
        description:
          "Trailing bytes contain a recognized container signature — the file is a likely polyglot.",
        severity: "High",
        confidence: "High",
        detection: "suspicious",
        evidence: ["trailing+signature correlation"],
        recommendation: "Inspect as a polyglot; test with the secondary format's parser.",
        tags: ["correlation", "polyglot"],
      })
    );
  }

  // Pattern 2: stego candidate
  const nearDup = has("hashing", "visually_identical_bytes_differ");
  const lsbSignal =
    has("steganography", "lsb_uniformity") ||
    has("steganography", "channel_entropy_asymmetry");
  if (nearDup && lsbSignal) {
    notes.push(
      "CORRELATION: a near-duplicate resource (visually identical, byte-different) coexists " +
      "with a steganographic signal. This is consistent with LSB or channel-based data hiding."
    );
    newFindings.push(
      makeFinding("correlation", "stego_pattern", {
        description: "Near-duplicate resource + stego heuristic signal — consistent with data hiding.",
        severity: "Medium",
        confidence: "Medium",
        detection: "heuristic",
        evidence: ["near_duplicate+lsb correlation"],
        recommendation: "Extract LSB planes from both resources and diff.",
        tags: ["correlation", "steganography"],
      })
    );
  }

  // Pattern 3: dropper pattern
  const scripts = (embedded.script_fragments as Record<string, number> | undefined) ?? {};
  const nScripts = Object.values(scripts).reduce((a, b) => a + b, 0);
  const hasUrl = findings.some(f => f.finding_type === "url_strings");
  const hasB64 =
    findings.some(f => f.finding_type === "base64_strings") ||
    findings.some(f => f.finding_type === "base64_block");
  if (nScripts >= 2 && (hasUrl || hasB64)) {
    notes.push(
      "CORRELATION: multiple script fragments coexist with URL/base64 indicators — dropper/loader pattern."
    );
    newFindings.push(
      makeFinding("correlation", "dropper_pattern", {
        description: "Multiple script fragments + URL/base64 indicators — dropper/loader pattern.",
        severity: "High",
        confidence: "Medium",
        detection: "suspicious",
        evidence: [`scripts=${nScripts}`, `url=${hasUrl}`, `base64=${hasB64}`],
        recommendation: "Decode base64; trace URLs; analyse script flow.",
        tags: ["correlation", "dropper"],
      })
    );
  }

  // Pattern 4: tamper
  const badCrc = has("metadata", "png_bad_crc") ? 1 : 0;
  const dimMismatch = has("image_analysis", "dimension_mismatch") ? 1 : 0;
  const baselineMismatch = has("hashing", "baseline_mismatch") ? 1 : 0;
  if (badCrc + dimMismatch + baselineMismatch >= 2) {
    notes.push(
      "CORRELATION: multiple tamper indicators (bad CRC / dimension mismatch / baseline mismatch) " +
      "co-occur — file appears modified."
    );
    newFindings.push(
      makeFinding("correlation", "tamper_pattern", {
        description: "Multiple tamper indicators co-occur — file appears modified.",
        severity: "High",
        confidence: "High",
        detection: "suspicious",
        evidence: [
          `bad_crc=${badCrc}`,
          `dim_mismatch=${dimMismatch}`,
          `baseline_mismatch=${baselineMismatch}`,
        ],
        tags: ["correlation", "tamper"],
      })
    );
  }

  if (!notes.length) {
    notes.push(
      "CORRELATION: no high-confidence cross-analyzer patterns observed. " +
      "This does not mean the file is clean — only that no single compound indicator fired."
    );
  }

  return { notes, findings: newFindings };
}
