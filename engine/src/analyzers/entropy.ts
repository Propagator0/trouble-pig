/**
 * engine/src/analyzers/entropy.ts
 * Shannon entropy analysis. Direct port of oracle/unicon/analyzers/entropy.py.
 */

import type { Finding, EngineConfig } from "../types.js";
import { makeFinding } from "./finding-factory.js";

export function shannonEntropy(data: Uint8Array): number {
  if (!data.length) return 0;
  const freq = new Uint32Array(256);
  for (const b of data) freq[b]++;
  let h = 0;
  const n = data.length;
  for (const c of freq) {
    if (c === 0) continue;
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

export function entropyMap(
  data: Uint8Array,
  window: number
): Array<[number, number]> {
  if (!data.length || window <= 0) return [];
  if (data.length <= window) return [[0, shannonEntropy(data)]];
  const points: Array<[number, number]> = [];
  const step = Math.max(1, Math.floor(window / 2));
  for (let i = 0; i + window <= data.length; i += step) {
    points.push([i, shannonEntropy(data.subarray(i, i + window))]);
  }
  return points;
}

export interface IcoParseResult {
  resources: Array<{
    index: number;
    kind: string;
    offset: number;
    length: number;
    data: Uint8Array;
    entropy?: number;
  }>;
  trailing_bytes: number;
  header: { count: number };
}

export function analyzeEntropy(
  data: Uint8Array,
  parseResult: IcoParseResult | null,
  cfg: EngineConfig
): { summary: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  const fileEnt = shannonEntropy(data);
  const emap = entropyMap(data, cfg.entropyWindow);
  const peak = emap.length ? Math.max(...emap.map(([, e]) => e)) : 0;
  const mean = emap.length ? emap.reduce((s, [, e]) => s + e, 0) / emap.length : 0;

  const hotspots = emap
    .filter(([, e]) => e >= cfg.entropyHighWatermark)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 3);

  for (const [off, e] of hotspots) {
    findings.push(
      makeFinding("entropy", "high_entropy_region", {
        description:
          `High-entropy region detected at offset 0x${off.toString(16).toUpperCase()} ` +
          `(${e.toFixed(3)} bits/byte, threshold ${cfg.entropyHighWatermark}). ` +
          `May indicate compressed/encrypted/encoded content.`,
        severity: e < 7.8 ? "Medium" : "High",
        confidence: "Low",
        detection: "heuristic",
        offset: off,
        length: cfg.entropyWindow,
        evidence: [`bits_per_byte=${e.toFixed(3)}`],
        recommendation: "Examine the bytes at this offset; correlate with signature/string hits.",
        tags: ["entropy", "heuristic"],
      })
    );
  }

  const perResource: Array<Record<string, unknown>> = [];
  if (parseResult) {
    for (const rec of parseResult.resources) {
      const ent = shannonEntropy(rec.data);
      rec.entropy = ent;
      perResource.push({
        index: rec.index,
        kind: rec.kind,
        offset: rec.offset,
        length: rec.length,
        entropy: ent,
      });
      if (ent >= cfg.entropyHighWatermark && rec.kind !== "png") {
        findings.push(
          makeFinding("entropy", "resource_high_entropy", {
            description:
              `Resource ${rec.index} (${rec.kind}) has entropy ${ent.toFixed(3)} ` +
              `bits/byte, which is high for a non-PNG resource.`,
            severity: "Medium",
            confidence: "Medium",
            detection: "heuristic",
            resource_index: rec.index,
            offset: rec.offset,
            length: rec.length,
            evidence: [`bits_per_byte=${ent.toFixed(3)}`],
            tags: ["entropy", "heuristic"],
          })
        );
      }
    }
  }

  let trailingEnt: number | null = null;
  if (parseResult && parseResult.trailing_bytes > 0 && parseResult.resources.length > 0) {
    const lastRes = parseResult.resources[parseResult.resources.length - 1];
    const end = lastRes.offset + lastRes.length;
    const trailing = data.subarray(end);
    trailingEnt = shannonEntropy(trailing);
    if (trailingEnt > Math.max(fileEnt - 1.0, 6.5)) {
      findings.push(
        makeFinding("entropy", "trailing_high_entropy", {
          description:
            `Trailing data (${trailing.length} bytes after last declared resource) ` +
            `has entropy ${trailingEnt.toFixed(3)} bits/byte.`,
          severity: "High",
          confidence: "Medium",
          detection: "suspicious",
          offset: end,
          length: trailing.length,
          evidence: [`bits_per_byte=${trailingEnt.toFixed(3)}`],
          recommendation: "Carve the trailing bytes and analyze independently.",
          tags: ["entropy", "trailing", "appended"],
        })
      );
    }
  }

  const summary: Record<string, unknown> = {
    file_entropy: Math.round(fileEnt * 10000) / 10000,
    mean_window_entropy: Math.round(mean * 10000) / 10000,
    peak_window_entropy: Math.round(peak * 10000) / 10000,
    window_size: cfg.entropyWindow,
    hotspot_count: hotspots.length,
    trailing_entropy:
      trailingEnt !== null ? Math.round(trailingEnt * 10000) / 10000 : null,
    per_resource: perResource,
    map_points: emap.slice(0, 512).map(([o, e]) => [o, Math.round(e * 1000) / 1000]),
  };

  return { summary, findings };
}
