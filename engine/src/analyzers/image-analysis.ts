/**
 * engine/src/analyzers/image-analysis.ts
 * Port of oracle/unicon/analyzers/image_analysis.py
 * Without Pillow in the browser, decode attempts use native Canvas/ImageBitmap
 * where available, or fall back to structural inference.
 */

import type { Finding } from "../types.js";
import { makeFinding } from "./finding-factory.js";
import { parsePngChunks } from "./metadata.js";

const COMMON_FAVICON_DIMS = new Set([16,32,48,64,128,180,192,256,512,1024]);

export interface ImageAnalysisParseResult {
  resources: Array<{
    index: number;
    kind: string;
    offset: number;
    length: number;
    width: number;
    height: number;
    data: Uint8Array;
  }>;
}

/**
 * Bytes a bare ICO DIB needs before Pillow will decode it: header, palette
 * (<= 8 bpp) and the XOR pixel rows (4-byte aligned) at the real
 * (un-doubled) height. The AND mask is not required.
 */
function bmpRequiredBytes(dib: Uint8Array): number {
  if (dib.length < 40) return 40;
  const v = new DataView(dib.buffer, dib.byteOffset, dib.byteLength);
  const headerSize = v.getUint32(0, true);
  const width = v.getInt32(4, true);
  const realHeight = Math.floor(Math.abs(v.getInt32(8, true)) / 2);
  const bpp = v.getUint16(14, true);
  const compression = v.getUint32(16, true);
  const colorsUsed = v.getUint32(32, true);
  if (compression !== 0) return headerSize; // compressed: size not derivable
  const palette = bpp <= 8 ? (colorsUsed || (1 << bpp)) * 4 : 0;
  const rowBytes = Math.floor((Math.abs(width) * bpp + 31) / 32) * 4;
  return headerSize + palette + rowBytes * realHeight;
}

/**
 * Whether Pillow's Image.open() would accept this PNG: it starts with IHDR
 * and every chunk read before the first IDAT has a valid CRC. Pillow raises
 * on a pre-IDAT CRC mismatch, surfaced as "cannot identify image file".
 */
function pngOpensCleanly(png: Uint8Array): boolean {
  const { chunks } = parsePngChunks(png);
  if (!chunks.length || chunks[0].name !== "IHDR") return false;
  for (const c of chunks) {
    if (c.name === "IDAT") break;
    if (!c.crcOk) return false;
  }
  return true;
}

export function analyzeImageAnalysis(
  parseResult: ImageAnalysisParseResult | null
): { result: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  const perResource: Record<string, unknown>[] = [];

  if (!parseResult) {
    return { result: { per_resource: [], note: "Not an ICO container" }, findings };
  }

  // Widths of resources that would decode; the oracle only size-checks decoded images.
  const decodedWidths: number[] = [];

  for (const rec of parseResult.resources) {
    const info: Record<string, unknown> = {
      index: rec.index,
      kind: rec.kind,
      declared_size: [rec.width, rec.height],
    };
    perResource.push(info);

    // Without Pillow/Canvas we can't decode, so we do structural analysis only.
    // Report the structural decode failure for non-decodable kinds.
    if (rec.kind === "unknown" || rec.data.length === 0 ||
        (rec.kind === "png" && !pngOpensCleanly(rec.data))) {
      info.decode_error = "Unknown format or empty resource";
      findings.push(
        makeFinding("image_analysis", "decode_failure", {
          description:
            `Resource ${rec.index} (${rec.kind}) failed to decode with ` +
            `Pillow: cannot identify image file. Corrupted image data or a non-image payload ` +
            `disguised as an icon entry is a strong anomaly.`,
          severity: "High",
          confidence: "High",
          detection: "suspicious",
          resource_index: rec.index,
          offset: rec.offset,
          length: rec.length,
          evidence: [`error=cannot identify image file`],
          recommendation: "Carve the resource and identify its true format.",
          tags: ["image", "decode", "corruption"],
        })
      );
      continue;
    } else if (rec.kind === "bmp") {
      // BMP: Pillow fails when the DIB is shorter than header + palette + XOR rows
      if (rec.data.length < bmpRequiredBytes(rec.data)) {
        info.decode_error = "image file is truncated";
        findings.push(
          makeFinding("image_analysis", "decode_failure", {
            description:
              `Resource ${rec.index} (bmp) failed to decode with ` +
              `Pillow: image file is truncated. Corrupted image data or a non-image payload ` +
              `disguised as an icon entry is a strong anomaly.`,
            severity: "High",
            confidence: "High",
            detection: "suspicious",
            resource_index: rec.index,
            offset: rec.offset,
            length: rec.length,
            evidence: [`error=image file is truncated`],
            recommendation: "Carve the resource and identify its true format.",
            tags: ["image", "decode", "corruption"],
          })
        );
        continue;
      }
    }

    // Size checks below only run for resources that decode (as in the oracle).
    // Unusual dimensions
    const w = rec.width, h = rec.height;
    decodedWidths.push(w);
    if ((w === 1 && h === 1) || w === 0 || h === 0 || w > 4096 || h > 4096) {
      findings.push(
        makeFinding("image_analysis", "unusual_dimensions", {
          description:
            `Resource ${rec.index}: unusual dimensions ${w}x${h}. ` +
            `Favicons typically range 16..256; unusual sizes may signal an atypical payload.`,
          severity: "Medium",
          confidence: "Medium",
          detection: "suspicious",
          resource_index: rec.index,
          evidence: [`size=${w}x${h}`],
          tags: ["image", "dimensions"],
        })
      );
    }

    // Extreme aspect ratio (oracle: round(w/h, 3), Low severity)
    if (h > 0) {
      const ar = Math.round((w / h) * 1000) / 1000;
      if (ar > 4 || ar < 0.25) {
        findings.push(
          makeFinding("image_analysis", "extreme_aspect_ratio", {
            description:
              `Resource ${rec.index}: aspect ratio ${ar} ` +
              `is extreme. A legitimate favicon is square or near-square.`,
            severity: "Low",
            confidence: "Medium",
            detection: "suspicious",
            resource_index: rec.index,
            evidence: [`aspect=${ar}`],
            tags: ["image", "aspect"],
          })
        );
      }
    }
  }

  if (decodedWidths.length > 0 && !decodedWidths.some(s => COMMON_FAVICON_DIMS.has(s))) {
    const sorted = [...COMMON_FAVICON_DIMS].sort((a, b) => a - b).join(", ");
    findings.push(
      makeFinding("image_analysis", "no_standard_favicon_size", {
        description:
          `None of the embedded images use a standard favicon size ` +
          `([${sorted}]). Got: [${decodedWidths.join(", ")}].`,
        severity: "Low",
        confidence: "Low",
        detection: "heuristic",
        evidence: [`sizes=[${decodedWidths.join(", ")}]`],
        tags: ["image", "dimensions"],
      })
    );
  }

  return { result: { per_resource: perResource }, findings };
}
