/**
 * engine/src/pipeline/runner.ts
 *
 * The 14-stage forensic pipeline. Single entry point for all surfaces
 * (Web Worker, CLI, GTK shell). Returns a fully-populated ForensicReport.
 *
 * Stage order mirrors oracle/unicon/core/pipeline.py exactly so parity
 * diffs are structurally comparable.
 *
 *  1  Identification
 *  2  Container parsing (ICO/CUR)
 *  3  Hashing (file + per-resource)
 *  4  Metadata (PNG chunks, BMP header)
 *  5  Signature / magic-byte scanning
 *  6  String analysis
 *  7  Entropy
 *  8  Image analysis
 *  9  Steganographic heuristics
 * 10  Embedded content
 * 11  Indicators (IOC / YARA)
 * 12  Correlation
 * 13  Risk assessment
 * 14  (Resource extraction — side-effect, CLI only)
 */

import type { ForensicReport, EngineConfig, Finding, HashSet } from "../types.js";
import { defaultConfig } from "../types.js";

import { identify }               from "../analyzers/identification.js";
import { looksLikeIco, parseIco } from "../codec/ico-parser.js";
import type { IcoParseResult }    from "../codec/ico-parser.js";
import { analyzeHashes }          from "../analyzers/hashing-analyzer.js";
import { analyzeMetadata }        from "../analyzers/metadata.js";
import { scanSignatures }          from "../analyzers/signatures.js";
import { analyzeStrings }         from "../analyzers/strings.js";
import { analyzeEntropy }         from "../analyzers/entropy.js";
import { analyzeImageAnalysis }   from "../analyzers/image-analysis.js";
import { analyzeSteganography }   from "../analyzers/steganography.js";
import { analyzeEmbeddedContent } from "../analyzers/embedded-content.js";
import { analyzeIndicators }      from "../analyzers/indicators.js";
import { correlate }              from "../analyzers/correlation.js";
import { assess }                 from "../analyzers/risk.js";
import { mmh3All }                from "../mmh3/conventions.js";

export const ENGINE_VERSION = "0.1.0-phase1";

function nowZ(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function makeAnomalyFinding(anomaly: string): Finding {
  const lower = anomaly.toLowerCase();
  const isMedium = ["overlap","trailing","out-of-bounds","past eof"]
    .some(t => lower.includes(t));
  return {
    id: Date.now().toString(16) + Math.random().toString(16).slice(2, 6),
    analyzer: "container",
    finding_type: "ico_anomaly",
    headline: "The ICO container has a structural problem",
    description: anomaly,
    severity: isMedium ? "Medium" : "Low",
    confidence: lower.includes("truncated") ? "High" : "Medium",
    detection: "detected",
    offset: null, length: null, resource_index: null,
    evidence: [anomaly],
    extracted: null, recommendation: null,
    tags: ["container", "ico"],
  };
}

export async function runPipeline(
  filename: string,
  data: Uint8Array,
  config?: Partial<EngineConfig>
): Promise<ForensicReport> {
  const cfg: EngineConfig = { ...defaultConfig(), ...config };
  const startedAt = nowZ();
  const errors: string[] = [];
  const allFindings: Finding[] = [];

  // ── 1. Identification ────────────────────────────────────────────────
  const { identity, findings: idFindings } = identify(filename, data, cfg);
  allFindings.push(...idFindings);

  // ── 2. Container parsing ─────────────────────────────────────────────
  let parseResult: IcoParseResult | null = null;
  const containerInfo: Record<string, unknown> = { detected: false, kind: null };

  if (looksLikeIco(data)) {
    try {
      parseResult = parseIco(data);
      containerInfo.detected      = true;
      containerInfo.kind          = parseResult.header.type_id === 1 ? "ico" : "cur";
      containerInfo.header        = {
        reserved: parseResult.header.reserved,
        type:     parseResult.header.type_id,
        count:    parseResult.header.count,
      };
      containerInfo.anomalies     = parseResult.anomalies;
      containerInfo.gaps          = parseResult.gaps;
      containerInfo.overlaps      = parseResult.overlaps;
      containerInfo.trailing_bytes = parseResult.trailing_bytes;
      containerInfo.truncated     = parseResult.truncated;

      for (const anomaly of parseResult.anomalies) {
        allFindings.push(makeAnomalyFinding(anomaly));
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      errors.push(`ICO parse failure: ${msg}`);
      allFindings.push({
        id: nowZ(),
        analyzer: "container",
        finding_type: "parse_error",
        headline: "The parser encountered an error processing this file",
        description: `ICO parser raised: ${msg}`,
        severity: "Medium", confidence: "Very High", detection: "detected",
        offset: null, length: null, resource_index: null,
        evidence: [msg], extracted: null, recommendation: null,
        tags: ["container", "error"],
      });
    }
  }

  // ── 3. Hashing ────────────────────────────────────────────────────────
  let fileHashes: HashSet = {};
  let resourceRecords: Array<Record<string, unknown>> = [];

  try {
    const { fileHashes: fh, findings: hf, resourceRecords: rr } =
      await analyzeHashes(data, parseResult as any, cfg);
    fileHashes = { ...fh, ...mmh3All(data) };
    allFindings.push(...hf);
    resourceRecords = rr.map(rec => ({
      index:       rec.index,
      kind:        rec.kind,
      offset:      rec.offset,
      length:      rec.length,
      width:       rec.width,
      height:      rec.height,
      bit_depth:   rec.bit_depth,
      color_count: rec.color_count,
      hotspot:     [rec.hotspot_x, rec.hotspot_y],
      hashes:      rec.hashes,
      perceived_hashes: rec.perceived_hashes,
      entropy:     rec.entropy,
    }));
  } catch (e) {
    errors.push(`Hashing error: ${e}`);
  }

  // ── 4. Metadata ───────────────────────────────────────────────────────
  let metaResult: Record<string, unknown> = {};
  try {
    const { result, findings: mf } = analyzeMetadata(parseResult as any);
    metaResult = result;
    allFindings.push(...mf);
  } catch (e) {
    metaResult = { error: String(e) };
    errors.push(`Metadata analyzer error: ${e}`);
  }

  // ── 5. Signature scanning ─────────────────────────────────────────────
  let sigHits: Array<Record<string, unknown>> = [];
  try {
    const { hits, findings: sf } = scanSignatures(data, cfg.magicScanStep);
    sigHits = hits;
    allFindings.push(...sf);
  } catch (e) {
    errors.push(`Signature scan error: ${e}`);
  }

  // ── 6. String analysis ────────────────────────────────────────────────
  let stringsSummary: Record<string, unknown> = {};
  try {
    const { summary, findings: strf } = analyzeStrings(data, cfg);
    stringsSummary = summary;
    allFindings.push(...strf);
  } catch (e) {
    stringsSummary = { error: String(e) };
    errors.push(`String analyzer error: ${e}`);
  }

  // ── 7. Entropy ────────────────────────────────────────────────────────
  let entropySummary: Record<string, unknown> = {};
  try {
    const { summary, findings: ef } = analyzeEntropy(data, parseResult as any, cfg);
    entropySummary = summary;
    allFindings.push(...ef);
    // Merge per-resource entropy into resource records
    const entByIdx = new Map<number, number>(
      ((summary.per_resource ?? []) as Array<{ index: number; entropy: number }>)
        .map(pr => [pr.index, pr.entropy])
    );
    for (const rec of resourceRecords as Array<Record<string, unknown>>) {
      const ent = entByIdx.get(rec.index as number);
      if (ent !== undefined) rec.entropy = ent;
    }
  } catch (e) {
    entropySummary = { error: String(e) };
    errors.push(`Entropy analyzer error: ${e}`);
  }

  // ── 8. Image analysis ─────────────────────────────────────────────────
  let imageResult: Record<string, unknown> = {};
  try {
    const { result, findings: imgf } = analyzeImageAnalysis(parseResult as any);
    imageResult = result;
    allFindings.push(...imgf);
  } catch (e) {
    imageResult = { error: String(e) };
    errors.push(`Image analyzer error: ${e}`);
  }

  // ── 9. Steganography ─────────────────────────────────────────────────
  let stegoSummary: Record<string, unknown> = {};
  try {
    const { summary, findings: stgf } = analyzeSteganography(data, parseResult as any, cfg);
    stegoSummary = summary;
    allFindings.push(...stgf);
  } catch (e) {
    stegoSummary = { error: String(e) };
    errors.push(`Steganography analyzer error: ${e}`);
  }

  // ── 10. Embedded content ──────────────────────────────────────────────
  let embeddedSummary: Record<string, unknown> = {};
  try {
    const { summary, findings: embf } = analyzeEmbeddedContent(data, parseResult, cfg);
    embeddedSummary = summary;
    allFindings.push(...embf);
  } catch (e) {
    embeddedSummary = { error: String(e) };
    errors.push(`Embedded-content analyzer error: ${e}`);
  }

  // ── 11. Indicators ────────────────────────────────────────────────────
  let indicatorsResult: Record<string, unknown> = {};
  try {
    const { result, findings: indf } = analyzeIndicators(
      data,
      fileHashes as Record<string, string>,
      stringsSummary,
      cfg
    );
    indicatorsResult = result;
    allFindings.push(...indf);
  } catch (e) {
    indicatorsResult = { error: String(e) };
    errors.push(`Indicator matcher error: ${e}`);
  }

  // ── 12. Correlation ───────────────────────────────────────────────────
  let correlationNotes: string[] = [];
  try {
    const { notes, findings: cf } = correlate(
      allFindings, entropySummary, stringsSummary, embeddedSummary
    );
    correlationNotes = notes;
    allFindings.push(...cf);
  } catch (e) {
    correlationNotes = [`Correlation stage error: ${e}`];
    errors.push(`Correlation error: ${e}`);
  }

  // ── 13. Risk assessment ───────────────────────────────────────────────
  const riskAssessment = assess(allFindings, cfg);

  // ── Assemble report ───────────────────────────────────────────────────
  const finishedAt = nowZ();

  return {
    schema_version: "sigil/1",
    report_id: (typeof crypto !== "undefined" && crypto.randomUUID)
      ? crypto.randomUUID()
      : Date.now().toString(16),
    environment: {
      surface: "web-worker",
      engine_version: ENGINE_VERSION,
      engine_build: null,
      runtime: typeof navigator !== "undefined"
        ? navigator.userAgent.slice(0, 80)
        : "node",
    },
    source: filename,
    started_at: startedAt,
    finished_at: finishedAt,
    file_identity: {
      filename:          identity.name,
      size:              identity.size,
      detected_format:   identity.detected_format,
      declared_extension: identity.extension || null,
      mime_by_extension: identity.mime_by_extension,
      mime_by_magic:     identity.mime_by_magic,
      is_polyglot_suspect: identity.is_polyglot_suspect,
      sniff_confidence:  identity.sniff_confidence,
    },
    container:      containerInfo,
    resources:      resourceRecords as any,
    hashes:         fileHashes,
    findings:       allFindings,
    signature_hits: sigHits as any,
    // Pass through unchanged: analyzeStrings already emits the oracle's shape
    // (total_strings, ascii_strings, utf16le_strings, by_category, samples).
    strings_summary: stringsSummary,
    entropy: {
      file_entropy:  entropySummary.file_entropy,
      peak_window:   entropySummary.peak_window_entropy,
      mean_window:   entropySummary.mean_window_entropy,
      window_size:   entropySummary.window_size,
      hotspots: (
        (entropySummary.map_points as Array<[number, number]> ?? [])
          .filter(([, e]) => e >= cfg.entropyHighWatermark)
          .slice(0, 3)
          .map(([offset, bits_per_byte]) => ({ offset, bits_per_byte }))
      ),
      per_resource: entropySummary.per_resource ?? [],
    },
    metadata:         metaResult,
    steganography:    stegoSummary,
    image_analysis:   imageResult,
    indicators:       indicatorsResult,
    risk_assessment:  riskAssessment,
    correlation_notes: correlationNotes,
    config: {
      entropy_window:          cfg.entropyWindow,
      entropy_high_watermark:  cfg.entropyHighWatermark,
      min_string_length:       cfg.minStringLength,
      hash_algorithms:         cfg.hashAlgorithms,
      risk_weights:            cfg.riskWeights,
    },
    errors,
  };
}
