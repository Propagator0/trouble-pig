/**
 * engine/src/analyzers/metadata.ts
 * Port of oracle/unicon/analyzers/metadata.py
 * PNG chunk walk + BMP header metadata extraction.
 */

import type { Finding } from "../types.js";
import { makeFinding } from "./finding-factory.js";

// Minimal PNG chunk walker — matches oracle/unicon/parsers/png.py
interface PngChunk {
  name: string;
  offset: number;
  length: number;
  crcOk: boolean;
  data: Uint8Array;
  dataOffset: number;
}

function crc32(data: Uint8Array): number {
  let c = 0 ^ ~0;
  for (let i = 0; i < data.length; i++) {
    c ^= data[i];
    for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
  }
  return (~c) >>> 0;
}

export function parsePngChunks(data: Uint8Array, baseOffset = 0): {
  chunks: PngChunk[];
  anomalies: string[];
  textChunks: Array<{ type: string; key: string; value: string }>;
  ihdr: Record<string, number> | null;
  trailingBytes: number;
} {
  const chunks: PngChunk[] = [];
  const anomalies: string[] = [];
  const textChunks: Array<{ type: string; key: string; value: string }> = [];
  let ihdr: Record<string, number> | null = null;
  let trailingBytes = 0;
  if (data.length < 8 + 8 + 13 + 4) { // magic + IHDR len+name + 13 bytes + crc
    anomalies.push("PNG too small to contain IHDR.");
    return { chunks, anomalies, textChunks, ihdr, trailingBytes };
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);

  const dec = new TextDecoder("latin1");
  let pos = 8; // skip PNG magic
  let seenIend = false;

  while (pos + 8 <= data.length) {
    const length = dv.getUint32(pos, false);
    const name = dec.decode(data.subarray(pos + 4, pos + 8));
    const dataStart = pos + 8;
    const dataEnd = dataStart + length;

    if (dataEnd + 4 > data.length) {
      anomalies.push(
        `PNG chunk '${name}' at 0x${(baseOffset + pos).toString(16).toUpperCase()} declares ` +
        `length ${length} but extends past EOF. Truncated.`
      );
      chunks.push({ name, offset: baseOffset + pos, length, crcOk: false,
                    data: data.subarray(dataStart), dataOffset: baseOffset + dataStart });
      break;
    }

    const chunkData = data.subarray(dataStart, dataEnd);
    const storedCrc = dv.getUint32(dataEnd, false);
    const nameBytes = new TextEncoder().encode(name);
    const combined = new Uint8Array(nameBytes.length + chunkData.length);
    combined.set(nameBytes);
    combined.set(chunkData, nameBytes.length);
    const calcCrc = crc32(combined);
    const crcOk = storedCrc === calcCrc;

    const chunk: PngChunk = {
      name, offset: baseOffset + pos, length, crcOk,
      data: chunkData, dataOffset: baseOffset + dataStart,
    };
    chunks.push(chunk);

    if (!crcOk) {
      anomalies.push(
        `PNG chunk '${name}' at 0x${(baseOffset + pos).toString(16).toUpperCase()} has a bad CRC ` +
        `(stored 0x${storedCrc.toString(16).padStart(8,"0")}, ` +
        `computed 0x${calcCrc.toString(16).padStart(8,"0")}). ` +
        `This can indicate tampering or a buggy encoder.`
      );
    }

    if (name === "IHDR" && ihdr === null && chunkData.length >= 13) {
      const v = new DataView(chunkData.buffer, chunkData.byteOffset, chunkData.byteLength);
      ihdr = {
        width: v.getUint32(0, false), height: v.getUint32(4, false),
        bit_depth: chunkData[8], color_type: chunkData[9],
        compression: chunkData[10], filter: chunkData[11], interlace: chunkData[12],
        offset: baseOffset + pos, chunk_index: chunks.length - 1,
      };
    }

    // Decode text chunks
    if (name === "tEXt") {
      const nul = chunkData.indexOf(0);
      const key = nul >= 0 ? dec.decode(chunkData.subarray(0, nul)) : dec.decode(chunkData);
      const value = nul >= 0 ? dec.decode(chunkData.subarray(nul + 1)) : "";
      textChunks.push({ type: "tEXt", key, value });
    }

    if (name === "IEND") {
      seenIend = true;
      const trailing = data.length - (dataEnd + 4);
      if (trailing > 0) {
        trailingBytes = trailing;
        anomalies.push(
          `PNG has ${trailing} trailing bytes after IEND chunk ` +
          `(ends 0x${(baseOffset + dataEnd + 4).toString(16).toUpperCase()}, buffer is ` +
          `0x${(baseOffset + data.length).toString(16).toUpperCase()}). Appended data is ` +
          `suspicious in a favicon.`
        );
      }
      break;
    }
    pos = dataEnd + 4;
  }

  if (!seenIend) anomalies.push("PNG stream ended without an IEND chunk (truncated or malformed).");
  return { chunks, anomalies, textChunks, ihdr, trailingBytes };
}

const NOTABLE_CHUNKS = new Set([
  "tEXt","zTXt","iTXt","eXIf","iCCP","pHYs","sRGB",
  "gAMA","cHRM","bKGD","tRNS","acTL","fcTL","fdAT",
]);

export function analyzeMetadata(
  parseResult: {
    resources: Array<{
      index: number;
      kind: string;
      offset: number;
      length: number;
      data: Uint8Array;
    }>;
  } | null
): { result: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  const perResource: Record<string, unknown>[] = [];

  if (!parseResult) {
    return { result: { per_resource: [], note: "Not an ICO container" }, findings };
  }

  for (const rec of parseResult.resources) {
    const meta: Record<string, unknown> = { index: rec.index, kind: rec.kind };

    if (rec.kind === "png" && rec.data.length >= 8) {
      const { chunks, anomalies: pngAnomalies, textChunks, ihdr, trailingBytes } =
        parsePngChunks(rec.data, rec.offset);

      meta.png = {
        ihdr,
        chunk_count: chunks.length,
        chunk_names: chunks.map(c => c.name),
        trailing_bytes: trailingBytes,
        text_chunks: textChunks,
        anomalies: pngAnomalies,
      };

      for (const chunk of chunks) {
        if (NOTABLE_CHUNKS.has(chunk.name)) {
          findings.push(
            makeFinding("metadata", "png_ancillary_chunk", {
              description:
                `Resource ${rec.index} contains PNG ancillary chunk '${chunk.name}' ` +
                `at 0x${chunk.offset.toString(16).toUpperCase()} (length ${chunk.length}). ` +
                `Ancillary chunks are normal but occasionally abused to smuggle data.`,
              severity: "Informational",
              confidence: "Very High",
              detection: "detected",
              resource_index: rec.index,
              offset: chunk.offset,
              length: chunk.length,
              evidence: [`chunk=${chunk.name}`, `crc_ok=${chunk.crcOk}`],
              tags: ["metadata", "png", chunk.name],
            })
          );
        }

        if (!chunk.crcOk) {
          findings.push(
            makeFinding("metadata", "png_bad_crc", {
              description:
                `PNG chunk '${chunk.name}' at 0x${chunk.offset.toString(16).toUpperCase()} ` +
                `in resource ${rec.index} has an invalid CRC. ` +
                `Tampering or a buggy encoder are the usual causes.`,
              severity: "Medium",
              confidence: "Very High",
              detection: "detected",
              resource_index: rec.index,
              offset: chunk.offset,
              length: chunk.length,
              evidence: [`chunk=${chunk.name}`],
              tags: ["metadata", "png", "crc"],
            })
          );
        }
      }

      for (const tc of textChunks) {
        const v = tc.value;
        if (["http://","https://","<script","eval(","powershell"].some(t => v.includes(t))) {
          findings.push(
            makeFinding("metadata", "png_text_chunk_suspicious", {
              description:
                `PNG text chunk '${tc.key}' in resource ${rec.index} ` +
                `contains script/URL-like material: ${v.slice(0, 120)}`,
              severity: "High",
              confidence: "High",
              detection: "suspicious",
              resource_index: rec.index,
              evidence: [`key=${tc.key}`, `value=${v.slice(0, 256)}`],
              tags: ["metadata", "png", "text"],
            })
          );
        }
      }
    }

    perResource.push(meta);
  }

  return { result: { per_resource: perResource }, findings };
}
