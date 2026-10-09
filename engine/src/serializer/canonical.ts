/**
 * Canonical serializer for sigil/1.
 *
 * CONTRACT (must match the Python oracle's output modulo PARITY_IGNORE fields):
 *   - Stable key order (defined by TOP_KEY_ORDER and FINDING_KEY_ORDER below)
 *   - Floats rounded to 4 decimal places
 *   - ISO-8601 UTC timestamps with Z suffix
 *   - Explicit null where a field is contractual but absent
 *   - __PARITY_IGNORE__ fields are excluded from parity diff
 *
 * The parity runner calls serialize() on the engine output and diffs it
 * against fixtures/expected/<name>.json, skipping __PARITY_IGNORE__ keys.
 */

export const TOP_KEY_ORDER = [
  "schema_version", "report_id", "environment",
  "source", "started_at", "finished_at",
  "file_identity", "container", "resources", "hashes",
  "findings", "signature_hits", "strings_summary", "entropy",
  "metadata", "steganography", "image_analysis", "indicators",
  "risk_assessment", "correlation_notes", "config", "errors",
] as const;

export const FINDING_KEY_ORDER = [
  "id", "analyzer", "finding_type", "headline",
  "description", "severity", "confidence", "detection",
  "offset", "length", "resource_index",
  "evidence", "extracted", "recommendation", "tags",
] as const;

/** Fields the parity runner ignores (timestamps, UUIDs, environment, finding ids). */
export const PARITY_IGNORE = new Set([
  "report_id", "environment", "started_at", "finished_at", "config", "id",
]);

/**
 * Paths the engine can't match by design: they need Pillow decoding, which
 * the browser surface doesn't have. Array indices are normalized to [].
 * Path-based rather than key-based so e.g. "format"/"mode" elsewhere still diff.
 */
export const PARITY_IGNORE_PATHS = new Set([
  "resources[].perceived_hashes",
  "metadata.per_resource[].bmp",
  "metadata.per_resource[].pillow",
  "metadata.per_resource[].pillow_error",
  "steganography",
  "image_analysis.per_resource[].format",
  "image_analysis.per_resource[].mode",
  "image_analysis.per_resource[].actual_size",
  "image_analysis.per_resource[].aspect_ratio",
  "image_analysis.per_resource[].has_transparency",
  "image_analysis.per_resource[].unique_colors",
  "image_analysis.per_resource[].decoded_pixel_hash",
  "image_analysis.per_resource[].decode_error",
]);

/** Float tolerance for parity: last-ulp differences between Python and JS are not drift. */
const FLOAT_EPSILON = 1e-9;

function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

function nowUtcZ(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** Reorder an object's keys to a canonical order. Unknown keys go last. */
function reorder<T extends Record<string, unknown>>(
  obj: T,
  order: readonly string[]
): T {
  const out: Record<string, unknown> = {};
  for (const k of order) {
    if (k in obj) out[k] = obj[k];
  }
  for (const k of Object.keys(obj)) {
    if (!(k in out)) out[k] = obj[k];
  }
  return out as T;
}

function canonicalFinding(f: Record<string, unknown>): Record<string, unknown> {
  // Round any float fields
  const out = { ...f };
  if (typeof out.offset === "number") out.offset = out.offset;  // int, not float
  if (typeof out.length === "number") out.length = out.length;  // int, not float
  return reorder(out, FINDING_KEY_ORDER);
}

function canonicalEntropy(e: Record<string, unknown>): Record<string, unknown> {
  return {
    file_entropy:   typeof e.file_entropy  === "number" ? round4(e.file_entropy)  : null,
    peak_window:    typeof e.peak_window   === "number" ? round4(e.peak_window)   : null,
    mean_window:    typeof e.mean_window   === "number" ? round4(e.mean_window)   : null,
    window_size:    e.window_size ?? 256,
    hotspots: ((e.hotspots ?? []) as Array<{ offset: number; bits_per_byte: number }>).map(
      (h) => ({ offset: h.offset, bits_per_byte: round4(h.bits_per_byte) })
    ),
    per_resource: ((e.per_resource ?? []) as Array<Record<string, unknown>>).map((r) => {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(r)) {
        out[k] = typeof v === "number" && !Number.isInteger(v) ? round4(v) : v;
      }
      return out;
    }),
  };
}

function canonicalRisk(ra: Record<string, unknown>): Record<string, unknown> {
  return {
    overall_severity:          ra.overall_severity ?? "Informational",
    weighted_score:            ra.weighted_score ?? 0,
    confidence_weighted_score: typeof ra.confidence_weighted_score === "number"
                                 ? round4(ra.confidence_weighted_score) : 0,
    findings_by_severity:  ra.findings_by_severity  ?? {},
    findings_by_analyzer:  ra.findings_by_analyzer  ?? {},
    total_findings:        ra.total_findings         ?? 0,
    narrative:             ra.narrative              ?? "",
  };
}

/**
 * Serialize a ForensicReport object into canonical sigil/1 JSON.
 * This is the only function the engine calls before writing a report.
 */
export function serialize(report: Record<string, unknown>): string {
  const doc: Record<string, unknown> = {
    schema_version: "sigil/1",
    report_id:      report.report_id ?? crypto.randomUUID?.() ?? "unknown",
    environment:    report.environment ?? null,
    source:         report.source ?? null,
    started_at:     report.started_at ?? nowUtcZ(),
    finished_at:    report.finished_at ?? nowUtcZ(),
    file_identity:  report.file_identity ?? null,
    container:      report.container ?? { detected: false },
    resources:      report.resources ?? [],
    hashes:         report.hashes ?? {},
    findings:       ((report.findings ?? []) as Array<Record<string, unknown>>)
                      .map(canonicalFinding),
    signature_hits: report.signature_hits ?? [],
    strings_summary: report.strings_summary ?? {},
    entropy:        canonicalEntropy(
                      (report.entropy as Record<string, unknown>) ?? {}
                    ),
    metadata:       report.metadata ?? {},
    steganography:  report.steganography ?? {},
    image_analysis: report.image_analysis ?? {},
    indicators:     report.indicators ?? {},
    risk_assessment: canonicalRisk(
                       (report.risk_assessment as Record<string, unknown>) ?? {}
                     ),
    correlation_notes: report.correlation_notes ?? [],
    config:         report.config ?? {},
    errors:         report.errors ?? [],
  };

  return JSON.stringify(reorder(doc, TOP_KEY_ORDER), null, 2);
}

/**
 * Compare two canonical report strings for parity.
 * Ignores PARITY_IGNORE fields. Returns null on match, or a diff description.
 */
export function parityDiff(
  expected: string,
  actual: string
): string | null {
  const exp = JSON.parse(expected) as Record<string, unknown>;
  const act = JSON.parse(actual) as Record<string, unknown>;

  const diffs: string[] = [];

  function diffValue(path: string, a: unknown, b: unknown): void {
    if (typeof a === "number" && typeof b === "number" &&
        Math.abs(a - b) <= FLOAT_EPSILON * Math.max(1, Math.abs(a))) return;
    if (JSON.stringify(a) !== JSON.stringify(b)) {
      diffs.push(
        `  ${path}:\n    expected: ${JSON.stringify(a, null, 2)
          .split("\n").join("\n    ")}\n    actual:   ${JSON.stringify(b, null, 2)
          .split("\n").join("\n    ")}`
      );
    }
  }

  function diffObj(
    path: string,
    a: Record<string, unknown>,
    b: Record<string, unknown>
  ): void {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of keys) {
      if (PARITY_IGNORE.has(k)) continue;
      const fullPath = path ? `${path}.${k}` : k;
      if (PARITY_IGNORE_PATHS.has(fullPath.replace(/\[\d+\]/g, "[]"))) continue;
      if (!(k in a)) {
        diffs.push(`  ${fullPath}: missing in expected`);
      } else if (!(k in b)) {
        diffs.push(`  ${fullPath}: missing in actual`);
      } else {
        diffAny(fullPath, a[k], b[k]);
      }
    }
  }

  // Recurse into arrays element-wise so PARITY_IGNORE and float tolerance
  // apply inside findings, resources, etc.
  function diffAny(path: string, a: unknown, b: unknown): void {
    if (Array.isArray(a) && Array.isArray(b)) {
      if (a.length !== b.length) {
        diffValue(path, a, b);
        return;
      }
      a.forEach((item, i) => diffAny(`${path}[${i}]`, item, b[i]));
    } else if (
      typeof a === "object" && a !== null && !Array.isArray(a) &&
      typeof b === "object" && b !== null && !Array.isArray(b)
    ) {
      diffObj(path, a as Record<string, unknown>, b as Record<string, unknown>);
    } else {
      diffValue(path, a, b);
    }
  }

  diffObj("", exp, act);
  return diffs.length ? diffs.join("\n") : null;
}
