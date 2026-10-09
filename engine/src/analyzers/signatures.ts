/**
 * engine/src/analyzers/signatures.ts
 * Recursive magic-byte scanner. Port of oracle/unicon/analyzers/signatures.py.
 */

import type { Finding, MagicHit, Confidence } from "../types.js";
import { makeFinding } from "./finding-factory.js";
import { hexpreview } from "./hashes.js";

interface Signature {
  name: string;
  mime: string;
  prefix: Uint8Array;
  minLength: number;
  confidence: Confidence;
  validator: ((data: Uint8Array, off: number) => [boolean, string]) | null;
  note: string;
}

function u8(s: string): Uint8Array {
  return new Uint8Array(s.split("").map((c) => c.charCodeAt(0)));
}
function hex(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function u16le(data: Uint8Array, off: number) {
  return data[off] | (data[off + 1] << 8);
}
function u32le(data: Uint8Array, off: number) {
  return (data[off] | (data[off+1]<<8) | (data[off+2]<<16) | (data[off+3]<<24)) >>> 0;
}

// Validators
function validatePe(data: Uint8Array, off: number): [boolean, string] {
  if (off + 0x40 > data.length) return [false, "header truncated"];
  const elfanew = u32le(data, off + 0x3c);
  const peOff = off + elfanew;
  if (peOff + 4 > data.length) return [false, "PE header pointer past EOF"];
  if (data[peOff] === 0x50 && data[peOff+1] === 0x45 && data[peOff+2] === 0 && data[peOff+3] === 0)
    return [true, `PE header at +0x${elfanew.toString(16).toUpperCase()}`];
  return [false, "no PE magic at e_lfanew"];
}

function validateZip(data: Uint8Array, off: number): [boolean, string] {
  if (off + 30 > data.length) return [false, "truncated LFH"];
  const version = u16le(data, off + 4);
  const fnLen = u16le(data, off + 26);
  const exLen = u16le(data, off + 28);
  if (version > 100 || fnLen > 4096) return [false, `implausible version/filename length (${version}/${fnLen})`];
  if (off + 30 + fnLen + exLen > data.length) return [false, "filename extends past EOF"];
  return [true, `version=${version}, filename_len=${fnLen}`];
}

function validatePdf(data: Uint8Array, off: number): [boolean, string] {
  if (off + 6 > data.length) return [false, "truncated"];
  return [true, "PDF header present"];
}

function validateHtml(data: Uint8Array, off: number): [boolean, string] {
  const window = new TextDecoder().decode(data.subarray(off, off + 512)).toLowerCase();
  if (["<html", "<!doctype", "<head", "<script", "<body"].some(t => window.includes(t)))
    return [true, "HTML tag present"];
  return [false, "no HTML tags nearby"];
}

function validateJs(data: Uint8Array, off: number): [boolean, string] {
  const window = new TextDecoder().decode(data.subarray(off, off + 256));
  if (["function", "var ", "eval(", "document.", "window.", "=>", "new ", "this."].some(t => window.includes(t)))
    return [true, "JS constructs present"];
  return [false, "no JS constructs nearby"];
}

function validateIco(data: Uint8Array, off: number): [boolean, string] {
  if (off + 22 > data.length) return [false, "header+first entry truncated"];
  const reserved = u16le(data, off);
  const typeId = u16le(data, off + 2);
  const count = u16le(data, off + 4);
  if (reserved !== 0 || (typeId !== 1 && typeId !== 2))
    return [false, `reserved/type invalid (${reserved},${typeId})`];
  if (count === 0 || count > 64) return [false, `implausible count ${count}`];
  // First directory entry
  const eOff = off + 6;
  const widthB = data[eOff];
  const heightB = data[eOff + 1];
  const eReserved = data[eOff + 3];
  const planes = u16le(data, eOff + 4);
  const bitCount = u16le(data, eOff + 6);
  if (eReserved !== 0) return [false, `first entry reserved=${eReserved} (must be 0)`];
  const validBit = new Set([0,1,2,4,8,16,24,32]);
  if (!validBit.has(bitCount)) return [false, `first entry bit_count=${bitCount} invalid`];
  if (![0, 1, 2, 4].includes(planes)) return [false, `first entry planes=${planes} implausible`];
  // Width byte: 0 means 256, otherwise must be a known icon size
  const validDims = new Set([0,1,4,8,12,16,20,24,32,40,48,60,64,72,96,120,128,144,180,192,256]);
  if (!validDims.has(widthB)) return [false, `first entry width byte ${widthB} not a known icon size`];
  const dataSize = u32le(data, eOff + 8);
  const dataOffset = u32le(data, eOff + 12);
  if (dataSize < 8 || dataSize > data.length) return [false, `first entry size implausible (${dataSize})`];
  if (dataOffset + dataSize > data.length + 1024) return [false, "first entry points past EOF"];
  return [true, `type=${typeId}, count=${count}, first=${widthB}x${heightB}, depth=${bitCount}`];
}

function validateElf(data: Uint8Array, off: number): [boolean, string] {
  if (off + 5 > data.length) return [false, "truncated ELF ident"];
  const eiClass = data[off + 4];
  if (eiClass !== 1 && eiClass !== 2) return [false, `invalid EI_CLASS=${eiClass}`];
  return [true, `ELF class=${eiClass}`];
}

function validateGzip(data: Uint8Array, off: number): [boolean, string] {
  if (off + 10 > data.length) return [false, "truncated gzip header"];
  return [true, `compression method=${data[off+2]}`];
}

function validatePng(data: Uint8Array, off: number): [boolean, string] {
  if (off + 8 > data.length) return [false, "truncated"];
  const sig = [0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a];
  for (let i = 0; i < 8; i++) if (data[off+i] !== sig[i]) return [false, "not exact PNG signature"];
  return [true, "PNG signature"];
}

function validateJpeg(data: Uint8Array, off: number): [boolean, string] {
  if (off + 3 > data.length) return [false, "truncated"];
  if (data[off] === 0xff && data[off+1] === 0xd8 && data[off+2] === 0xff)
    return [true, `JPEG marker 0x${data[off+2].toString(16)}`];
  return [false, "not JPEG SOI"];
}

function validateWebp(data: Uint8Array, off: number): [boolean, string] {
  if (off + 12 > data.length) return [false, "truncated"];
  if (data[off]===0x52&&data[off+1]===0x49&&data[off+2]===0x46&&data[off+3]===0x46 &&
      data[off+8]===0x57&&data[off+9]===0x45&&data[off+10]===0x42&&data[off+11]===0x50)
    return [true, "RIFF/WEBP"];
  return [false, "no WEBP form"];
}

function validateSqlite(data: Uint8Array, off: number): [boolean, string] {
  if (off + 16 > data.length) return [false, "truncated"];
  const expected = "SQLite format 3\x00";
  for (let i = 0; i < 16; i++) if (data[off+i] !== expected.charCodeAt(i)) return [false, "not exact SQLite header"];
  return [true, "SQLite header"];
}

const SIGNATURES: Signature[] = [
  { name: "PE/COFF executable",  mime: "application/x-msdownload",      prefix: hex("4d5a"),                     minLength: 64,  confidence: "High",      validator: validatePe,     note: "Windows/DOS executable" },
  { name: "ELF executable",       mime: "application/x-elf",             prefix: hex("7f454c46"),                 minLength: 5,   confidence: "Very High", validator: validateElf,    note: "Linux/Unix executable" },
  { name: "ZIP archive (LFH)",    mime: "application/zip",               prefix: hex("504b0304"),                 minLength: 30,  confidence: "High",      validator: validateZip,    note: "Also JAR/APK/EPUB/DOCX container" },
  { name: "ZIP archive (CD)",     mime: "application/zip",               prefix: hex("504b0506"),                 minLength: 22,  confidence: "High",      validator: validateZip,    note: "End-of-central-directory" },
  { name: "ZIP spanned",          mime: "application/zip",               prefix: hex("504b0708"),                 minLength: 8,   confidence: "Medium",    validator: null,           note: "Data descriptor" },
  { name: "GZIP",                 mime: "application/gzip",              prefix: hex("1f8b"),                     minLength: 10,  confidence: "Very High", validator: validateGzip,   note: "" },
  { name: "RAR archive",          mime: "application/vnd.rar",           prefix: u8("Rar!\x1a\x07"),              minLength: 7,   confidence: "Very High", validator: null,           note: "" },
  { name: "7-Zip archive",        mime: "application/x-7z-compressed",   prefix: hex("377abcaf271c"),             minLength: 6,   confidence: "Very High", validator: null,           note: "" },
  { name: "PDF document",         mime: "application/pdf",               prefix: u8("%PDF-"),                     minLength: 6,   confidence: "High",      validator: validatePdf,    note: "Embedded PDF is unusual in an icon" },
  { name: "JPEG image",           mime: "image/jpeg",                    prefix: hex("ffd8ff"),                   minLength: 3,   confidence: "Very High", validator: validateJpeg,   note: "" },
  { name: "PNG image",            mime: "image/png",                     prefix: hex("89504e470d0a1a0a"),         minLength: 8,   confidence: "Very High", validator: validatePng,    note: "" },
  { name: "GIF image",            mime: "image/gif",                     prefix: u8("GIF89a"),                    minLength: 6,   confidence: "Very High", validator: null,           note: "" },
  { name: "GIF image",            mime: "image/gif",                     prefix: u8("GIF87a"),                    minLength: 6,   confidence: "Very High", validator: null,           note: "" },
  { name: "WebP image",           mime: "image/webp",                    prefix: u8("RIFF"),                      minLength: 12,  confidence: "Medium",    validator: validateWebp,   note: "RIFF container" },
  { name: "BMP image",            mime: "image/bmp",                     prefix: u8("BM"),                        minLength: 14,  confidence: "Medium",    validator: null,           note: "Common; only flag inside non-BMP context" },
  { name: "ICO/CUR container",    mime: "image/x-icon",                  prefix: hex("00000100"),                 minLength: 22,  confidence: "Very High", validator: validateIco,    note: "Nested icon-in-icon" },
  { name: "CUR container",        mime: "image/x-icon",                  prefix: hex("00000200"),                 minLength: 22,  confidence: "Very High", validator: validateIco,    note: "Cursor" },
  { name: "SQLite database",      mime: "application/vnd.sqlite3",       prefix: u8("SQLite format 3\x00"),       minLength: 16,  confidence: "Very High", validator: validateSqlite, note: "Unusual embedded database" },
  { name: "XML document",         mime: "application/xml",               prefix: u8("<?xml"),                     minLength: 5,   confidence: "High",      validator: null,           note: "Possibly SVG/XAML payload" },
  { name: "HTML document",        mime: "text/html",                     prefix: u8("<!DOCTYPE"),                 minLength: 9,   confidence: "Medium",    validator: validateHtml,   note: "Blink/WebView browsers may auto-render" },
  { name: "HTML document",        mime: "text/html",                     prefix: u8("<html"),                     minLength: 5,   confidence: "Medium",    validator: validateHtml,   note: "" },
  { name: "JavaScript",           mime: "application/javascript",        prefix: u8("//"),                        minLength: 2,   confidence: "Low",       validator: validateJs,     note: "Heuristic only" },
];

const HIGH_SEVERITY_PREFIXES = new Set(["PE", "ELF", "ZIP", "RAR", "7-", "GZIP", "PDF", "SQLite"]);

// Build lookup: first byte -> signatures
const FIRST_BYTE_MAP = new Map<number, Signature[]>();
for (const sig of SIGNATURES) {
  if (!sig.prefix.length) continue;
  const b = sig.prefix[0];
  if (!FIRST_BYTE_MAP.has(b)) FIRST_BYTE_MAP.set(b, []);
  FIRST_BYTE_MAP.get(b)!.push(sig);
}

export function scanSignatures(
  data: Uint8Array,
  step = 1,
  maxHits = 2000
): { hits: MagicHit[]; findings: Finding[] } {
  const hits: MagicHit[] = [];
  const findings: Finding[] = [];
  const n = data.length;
  let pos = 0;

  while (pos < n && hits.length < maxHits) {
    const b = data[pos];
    const candidates = FIRST_BYTE_MAP.get(b);
    if (candidates) {
      let matched = false;
      for (const sig of candidates) {
        const plen = sig.prefix.length;
        if (pos + plen > n) continue;
        let match = true;
        for (let k = 0; k < plen; k++) {
          if (data[pos + k] !== sig.prefix[k]) { match = false; break; }
        }
        if (!match) continue;
        let ok = true;
        let note = "";
        if (sig.validator) {
          [ok, note] = sig.validator(data, pos);
        }
        if (!ok) continue;
        hits.push({
          name: sig.name,
          offset: pos,
          length: plen,
          confidence: sig.confidence,
          mime: sig.mime,
          note: note || sig.note,
          hex_preview: hexpreview(data, pos, Math.min(16, plen + 8)),
        });
        pos += plen;
        matched = true;
        break;
      }
      if (!matched) pos += step;
    } else {
      pos += step;
    }
  }

  // Promote non-offset-0 hits to findings
  for (const h of hits) {
    if (h.offset === 0) continue;
    const isHighSev = [...HIGH_SEVERITY_PREFIXES].some(p => h.name.startsWith(p));
    findings.push(
      makeFinding("signatures", "embedded_signature", {
        description:
          `Embedded ${h.name} signature detected at offset 0x${h.offset.toString(16).toUpperCase()}. ` +
          `An embedded executable/archive inside an icon is highly unusual and may indicate an appended or smuggled payload.`,
        severity: isHighSev ? "High" : "Medium",
        confidence: h.confidence,
        detection: (h.confidence === "High" || h.confidence === "Very High") ? "detected" : "suspicious",
        offset: h.offset,
        length: h.length,
        evidence: [h.hex_preview ?? "", `mime=${h.mime}`, h.note ?? ""].filter(Boolean),
        recommendation: "Carve bytes from this offset and analyze the embedded object in isolation.",
        tags: ["embedded", "signature", h.name.toLowerCase().replace(/[/ ]/g, "_")],
      })
    );
  }

  return { hits, findings };
}
