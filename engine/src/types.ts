/**
 * engine/src/types.ts
 * Core type definitions for the Trouble Pig TypeScript engine.
 * Mirrors oracle/unicon/core/models.py exactly.
 */

// ── Enumerations ──────────────────────────────────────────────────────────

export type Severity =
| "Informational"
| "Low"
| "Medium"
| "High"
| "Critical";

export type Confidence =
| "None"
| "Low"
| "Medium"
| "High"
| "Very High";

export type DetectionLevel =
| "detected"
| "suspicious"
| "heuristic"
| "not_detected"
| "unknown";

// ── Finding ───────────────────────────────────────────────────────────────

export interface Finding {
  id: string;
  analyzer: string;
  finding_type: string;
  headline: string;        // from catalog/findings.json
  description: string;
  severity: Severity;
  confidence: Confidence;
  detection: DetectionLevel;
  offset: number | null;
  length: number | null;
  resource_index: number | null;
  evidence: string[];
  extracted: string | null;
  recommendation: string | null;
  tags: string[];
}

// ── MagicHit ──────────────────────────────────────────────────────────────

export interface MagicHit {
  name: string;
  offset: number;
  length: number | null;
  confidence: Confidence;
  mime: string | null;
  note: string | null;
  hex_preview: string | null;
}

// ── ResourceRecord ────────────────────────────────────────────────────────

export interface ResourceRecord {
  index: number;
  kind: "png" | "bmp" | "raw" | "unknown";
  offset: number;
  length: number;
  width: number;
  height: number;
  bit_depth: number;
  color_count: number;
  hotspot_x: number;
  hotspot_y: number;
  notes: string[];
  hashes: HashSet;
  perceived_hashes: HashSet;
  entropy: number | null;
}

// ── HashSet ───────────────────────────────────────────────────────────────

export interface HashSet {
  md5?: string | null;
  sha1?: string | null;
  sha256?: string | null;
  sha512?: string | null;
  mmh3_shodan_fofa_signed?: number | null;
  mmh3_shodan_fofa_unsigned?: number | null;
  mmh3_raw_signed?: number | null;
  mmh3_raw_unsigned?: number | null;
  crc32?: number | null;
}

// ── Config ────────────────────────────────────────────────────────────────

export interface EngineConfig {
  maxFileBytes: number;
  hashAlgorithms: string[];
  minStringLength: number;
  maxStringsReported: number;
  stringEntropyThreshold: number;
  entropyWindow: number;
  entropyHighWatermark: number;
  lsbLookahead: number;
  lsbHighWatermark: number;
  magicScanStep: number;
  scanTrailingData: boolean;
  riskWeights: Record<string, number>;
  iocHashes: Set<string>;
  iocStrings: string[];
}

export function defaultConfig(): EngineConfig {
  return {
    maxFileBytes: 64 * 1024 * 1024,
    hashAlgorithms: ["sha256", "sha512", "sha1", "md5"],
    minStringLength: 4,
    maxStringsReported: 500,
    stringEntropyThreshold: 4.5,
    entropyWindow: 256,
    entropyHighWatermark: 7.5,
    lsbLookahead: 2048,
    lsbHighWatermark: 0.49,
    magicScanStep: 1,
    scanTrailingData: true,
    riskWeights: {
      Informational: 1,
      Low: 4,
      Medium: 9,
      High: 20,
      Critical: 50,
    },
    iocHashes: new Set(),
    iocStrings: [],
  };
}

// ── Report ────────────────────────────────────────────────────────────────

export interface ForensicReport {
  schema_version: "sigil/1";
  report_id: string;
  environment: {
    surface: "python-oracle" | "cli" | "gtk-flatpak" | "web-worker";
    engine_version: string;
    engine_build: string | null;
    runtime: string | null;
  };
  source: string;
  started_at: string;
  finished_at: string;
  file_identity: Record<string, unknown>;
  container: Record<string, unknown>;
  resources: ResourceRecord[];
  hashes: HashSet;
  findings: Finding[];
  signature_hits: MagicHit[];
  strings_summary: Record<string, unknown>;
  entropy: Record<string, unknown>;
  metadata: Record<string, unknown>;
  steganography: Record<string, unknown>;
  image_analysis: Record<string, unknown>;
  indicators: Record<string, unknown>;
  risk_assessment: Record<string, unknown>;
  correlation_notes: string[];
  config: Record<string, unknown>;
  errors: string[];
}
