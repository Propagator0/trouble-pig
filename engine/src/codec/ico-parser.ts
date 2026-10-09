/**
 * engine/src/codec/ico.ts — structural parser
 * Direct port of oracle/unicon/parsers/ico.py.
 * The Manufactory ico.ts (packages/codec/src/ico.ts) handles
 * encode/decode/LSB stego. This file handles forensic parsing.
 */

import type { ResourceRecord } from "../types.js";

const PNG_MAGIC = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

export interface IcoHeader {
  reserved: number;
  type_id: number;
  count: number;
}

export interface IcoDirEntry {
  width: number;
  height: number;
  color_count: number;
  reserved: number;
  planes: number;
  bit_count: number;
  data_size: number;
  data_offset: number;
}

export interface IcoParseResult {
  header: IcoHeader;
  entries: IcoDirEntry[];
  resources: ResourceRecord[];
  anomalies: string[];
  trailing_bytes: number;
  gaps: Array<[number, number]>;
  overlaps: Array<[number, number]>;
  truncated: boolean;
}

function dv(data: Uint8Array): DataView {
  return new DataView(data.buffer, data.byteOffset, data.byteLength);
}

function readU8(data: Uint8Array, off: number) { return data[off]; }
function readU16LE(data: Uint8Array, off: number) { return dv(data).getUint16(off, true); }
function readU32LE(data: Uint8Array, off: number) { return dv(data).getUint32(off, true); }
function readI32LE(data: Uint8Array, off: number) { return dv(data).getInt32(off, true); }

function classifyBlob(blob: Uint8Array): "png" | "bmp" | "unknown" {
  if (!blob.length) return "unknown";
  if (
    blob.length >= 8 &&
    blob[0] === PNG_MAGIC[0] && blob[1] === PNG_MAGIC[1] &&
    blob[2] === PNG_MAGIC[2] && blob[3] === PNG_MAGIC[3]
  ) return "png";
  if (blob.length >= 4 && blob[0] === 0x28 && blob[1] === 0 && blob[2] === 0 && blob[3] === 0)
    return "bmp";
  if (blob.length >= 4 && blob[1] === 0 && blob[2] === 0 && blob[3] === 0 &&
      (blob[0] === 0x6c || blob[0] === 0x7c || blob[0] === 0x28))
    return "bmp";
  return "unknown";
}

function crossCheckDimensions(
  rec: ResourceRecord,
  entry: IcoDirEntry,
  anomalies: string[]
): void {
  if (rec.kind === "png" && rec.data.length >= 24) {
    try {
      const v = dv(rec.data as unknown as Uint8Array);
      const w = v.getUint32(16, false);
      const h = v.getUint32(20, false);
      if (w !== entry.width || (h !== entry.height && h !== entry.height * 2)) {
        anomalies.push(
          `Entry ${rec.index}: directory says ${entry.width}x${entry.height}, ` +
          `embedded PNG IHDR says ${w}x${h}. Mismatch may be benign but warrants review.`
        );
      }
    } catch { /* ignore */ }
  } else if (rec.kind === "bmp" && (rec.data as unknown as Uint8Array).length >= 12) {
    try {
      const v = dv(rec.data as unknown as Uint8Array);
      const w = v.getInt32(4, true);
      const h = v.getInt32(8, true);
      const realH = Math.abs(h) >> 1;
      if (w !== entry.width || realH !== entry.height) {
        anomalies.push(
          `Entry ${rec.index}: directory says ${entry.width}x${entry.height}, ` +
          `embedded BMP header says ${w}x${realH} (raw height ${h}).`
        );
      }
    } catch { /* ignore */ }
  }
}

export function looksLikeIco(data: Uint8Array): boolean {
  if (data.length < 6) return false;
  const reserved = readU16LE(data, 0);
  const type_id = readU16LE(data, 2);
  return reserved === 0 && (type_id === 1 || type_id === 2);
}

export function parseIco(data: Uint8Array): IcoParseResult {
  const anomalies: string[] = [];
  const result: IcoParseResult = {
    header: { reserved: 0, type_id: 0, count: 0 },
    entries: [],
    resources: [],
    anomalies,
    trailing_bytes: 0,
    gaps: [],
    overlaps: [],
    truncated: false,
  };

  if (data.length < 6) {
    anomalies.push(`File is too small to contain an ICO header (${data.length} bytes < 6).`);
    result.truncated = true;
    return result;
  }

  const reserved = readU16LE(data, 0);
  const type_id = readU16LE(data, 2);
  let count = readU16LE(data, 4);

  result.header = { reserved, type_id, count };

  if (reserved !== 0)
    anomalies.push(`ICO reserved field is ${reserved}, expected 0 (spec requires zero)`);
  if (type_id !== 1 && type_id !== 2)
    anomalies.push(
      `ICO type field is ${type_id}; expected 1 (icon) or 2 (cursor). File may be mislabeled or polyglot.`
    );

  const dirBytesNeeded = 6 + count * 16;
  if (count > 0xffff)
    anomalies.push(`Absurd resource count ${count}; capping to readable entries.`);
  if (dirBytesNeeded > data.length) {
    const realCount = Math.max(0, Math.floor((data.length - 6) / 16));
    anomalies.push(
      `Directory declares ${count} entries but only ${realCount} fit before EOF; file is truncated.`
    );
    count = realCount;
    result.truncated = true;
  }

  const seenRanges: Array<[number, number, number]> = []; // [off, end, idx]

  for (let i = 0; i < count; i++) {
    const base = 6 + i * 16;
    if (base + 16 > data.length) {
      anomalies.push(
        `Out-of-bounds read while reading directory entry ${i}: ` +
        `need 0x${base.toString(16).toUpperCase()}..0x${(base + 16).toString(16).toUpperCase()}, ` +
        `file is 0x${data.length.toString(16).toUpperCase()}`
      );
      result.truncated = true;
      break;
    }

    const wb = readU8(data, base);
    const hb = readU8(data, base + 1);
    const colorCount = readU8(data, base + 2);
    const reservedB = readU8(data, base + 3);
    const planes = readU16LE(data, base + 4);
    const bitCount = readU16LE(data, base + 6);
    const dataSize = readU32LE(data, base + 8);
    const dataOffset = readU32LE(data, base + 12);

    const width = wb === 0 ? 256 : wb;
    const height = hb === 0 ? 256 : hb;

    const entry: IcoDirEntry = {
      width, height, color_count: colorCount, reserved: reservedB,
      planes, bit_count: bitCount, data_size: dataSize, data_offset: dataOffset,
    };
    result.entries.push(entry);

    if (reservedB !== 0)
      anomalies.push(`Entry ${i}: reserved byte is ${reservedB} (expected 0)`);

    // Pull the blob. Same order as the oracle's _safe_read: the out-of-bounds
    // anomaly fires for every over-long read, then either a partial recovery
    // or (offset at/after EOF) an empty resource.
    let blob: Uint8Array;
    if (dataOffset + dataSize > data.length) {
      anomalies.push(
        `Out-of-bounds read while reading resource ${i} ` +
        `(declared offset 0x${dataOffset.toString(16).toUpperCase()}, ` +
        `size 0x${dataSize.toString(16).toUpperCase()}): ` +
        `need 0x${dataOffset.toString(16).toUpperCase()}..0x${(dataOffset + dataSize).toString(16).toUpperCase()}, ` +
        `file is 0x${data.length.toString(16).toUpperCase()}`
      );
      if (dataOffset < data.length) {
        blob = data.subarray(dataOffset);
        anomalies.push(
          `Entry ${i}: declared size 0x${dataSize.toString(16).toUpperCase()} exceeds EOF; recovered ${blob.length} bytes (truncated).`
        );
        result.truncated = true;
      } else {
        blob = new Uint8Array(0);
        anomalies.push(`Entry ${i}: offset 0x${dataOffset.toString(16).toUpperCase()} is past EOF; resource is empty.`);
      }
    } else {
      blob = data.subarray(dataOffset, dataOffset + dataSize);
    }

    const kind = classifyBlob(blob);
    const rec: ResourceRecord = {
      index: i,
      kind,
      offset: dataOffset,
      length: dataSize,
      width,
      height,
      bit_depth: bitCount,
      color_count: colorCount,
      hotspot_x: type_id === 2 ? planes : 0,
      hotspot_y: type_id === 2 ? bitCount : 0,
      notes: [],
      hashes: {},
      perceived_hashes: {},
      entropy: null,
      data: blob,
    } as ResourceRecord & { data: Uint8Array };

    crossCheckDimensions(rec, entry, anomalies);
    result.resources.push(rec);
    seenRanges.push([dataOffset, dataOffset + dataSize, i]);
  }

  // Structural integrity sweep
  seenRanges.sort(([a], [b]) => a - b);

  // Overlaps
  for (let j = 1; j < seenRanges.length; j++) {
    const [offPrev, endPrev, idxPrev] = seenRanges[j - 1];
    const [offCur, , idxCur] = seenRanges[j];
    if (offCur < endPrev) {
      result.overlaps.push([idxPrev, idxCur]);
      anomalies.push(
        `Resource ${idxPrev} (0x${offPrev.toString(16).toUpperCase()}..0x${endPrev.toString(16).toUpperCase()}) overlaps ` +
        `resource ${idxCur} starting at 0x${offCur.toString(16).toUpperCase()}. ` +
        `Overlapping ICO resources are unusual and can hide appended payloads.`
      );
    }
  }

  // Gaps
  const dirEnd = 6 + count * 16;
  if (seenRanges.length > 0) {
    const firstOff = seenRanges[0][0];
    if (firstOff > dirEnd) {
      result.gaps.push([dirEnd, firstOff]);
      anomalies.push(
        `Uncovered gap of ${firstOff - dirEnd} bytes between directory ` +
        `end (0x${dirEnd.toString(16).toUpperCase()}) and first resource (0x${firstOff.toString(16).toUpperCase()}). May contain hidden data.`
      );
    }
    for (let j = 1; j < seenRanges.length; j++) {
      const [, endPrev] = seenRanges[j - 1];
      const [offCur] = seenRanges[j];
      if (offCur > endPrev) {
        result.gaps.push([endPrev, offCur]);
        anomalies.push(
          `Gap of ${offCur - endPrev} bytes between resources at 0x${endPrev.toString(16).toUpperCase()}..0x${offCur.toString(16).toUpperCase()}.`
        );
      }
    }
    const [lastOff, lastEnd] = seenRanges[seenRanges.length - 1];
    void lastOff;
    if (lastEnd < data.length) {
      result.trailing_bytes = data.length - lastEnd;
      anomalies.push(
        `${result.trailing_bytes} trailing bytes after last declared ` +
        `resource (ends 0x${lastEnd.toString(16).toUpperCase()}, file is 0x${data.length.toString(16).toUpperCase()}). ` +
        `Trailing data is a common place to smuggle appended payloads.`
      );
    }
  } else if (dirEnd < data.length) {
    result.trailing_bytes = data.length - dirEnd;
    anomalies.push(
      `${result.trailing_bytes} bytes after directory but no resources declared.`
    );
  }

  return result;
}
