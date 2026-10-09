/**
 * engine/src/analyzers/embedded-content.ts
 * Port of oracle/unicon/analyzers/embedded_content.py
 */

import type { Finding, EngineConfig } from "../types.js";
import { makeFinding } from "./finding-factory.js";

const SCRIPT_PATTERNS: Array<[Uint8Array, string, string]> = [
  [enc("<script"),     "html_script_tag",   "HTML <script> tag"],
  [enc("<iframe"),     "html_iframe_tag",   "HTML <iframe> tag"],
  [enc("javascript:"), "js_pseudo_uri",    "javascript: URI"],
  [enc("vbscript:"),   "vbs_pseudo_uri",   "VBScript URI"],
  [enc("eval("),       "js_eval",          "JavaScript eval()"],
  [enc("Function("),   "js_function",      "JavaScript Function()"],
  [enc("document.write"), "js_document_write", "document.write"],
  [enc("fromCharCode"), "js_fromcharcode", "String.fromCharCode obfuscation"],
  [enc("CreateObject"), "vba_createobject", "VBA/COM CreateObject"],
  [enc("ActiveXObject"), "vba_activex",    "ActiveXObject"],
  [enc("exec("),       "py_exec",          "Python exec()"],
  [enc("__import__"),  "py_import",        "Python __import__"],
  [enc("os.system"),   "py_os_system",     "Python os.system"],
  [enc("subprocess"),  "py_subprocess",    "Python subprocess"],
  [enc("#!/bin/"),     "shebang",          "POSIX shebang"],
];

function enc(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

function findAll(data: Uint8Array, pattern: Uint8Array): number[] {
  const offsets: number[] = [];
  let pos = 0;
  while (pos <= data.length - pattern.length) {
    let match = true;
    for (let k = 0; k < pattern.length; k++) {
      if (data[pos + k] !== pattern[k]) { match = false; break; }
    }
    if (match) { offsets.push(pos); pos += pattern.length; }
    else pos++;
  }
  return offsets;
}

function hexBytes(data: Uint8Array, off: number, len = 32): string {
  return [...data.subarray(off, Math.min(off + len, data.length))]
    .map(b => b.toString(16).padStart(2,"0"))
    .join(" ");
}

export function analyzeEmbeddedContent(
  data: Uint8Array,
  _parseResult: unknown,
  _cfg: EngineConfig
): { summary: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  const scriptFragments: Record<string, number> = {};

  for (const [pattern, key] of SCRIPT_PATTERNS) {
    const offsets = findAll(data, pattern);
    if (!offsets.length) continue;
    scriptFragments[key] = offsets.length;
    findings.push(
      makeFinding("embedded_content", "script_fragment", {
        description:
          `Embedded scripting construct '${key}' detected (${offsets.length} occurrence(s)). ` +
          `First at 0x${offsets[0].toString(16).toUpperCase()}. ` +
          `Script fragments inside an icon are highly anomalous.`,
        severity: "High",
        confidence: "High",
        detection: "detected",
        offset: offsets[0],
        evidence: [
          `pattern=${key}`,
          `count=${offsets.length}`,
          `context=${hexBytes(data, Math.max(0, offsets[0] - 16))}`,
        ],
        recommendation: "Treat as a potential dropper; extract and inspect the script in an isolated sandbox.",
        tags: ["script", "embedded", key],
      })
    );
  }

  // UUencoded blocks
  const UUBEGIN = enc("begin ");
  const uuOffsets = findAll(data, UUBEGIN);
  for (const off of uuOffsets) {
    // Quick plausibility: next 3 bytes should be octal digits, then space
    const perm = data.subarray(off + 6, off + 9);
    const isOctal = perm.every(b => b >= 0x30 && b <= 0x37);
    if (isOctal && data[off + 9] === 0x20) {
      findings.push(
        makeFinding("embedded_content", "uuencoded_block", {
          description:
            "UUencoded block detected. UUencoding is rare today and its presence in an icon is suspicious for legacy smuggling.",
          severity: "Medium",
          confidence: "High",
          detection: "detected",
          offset: off,
          length: null,
          evidence: [`start=0x${off.toString(16).toUpperCase()}`],
          recommendation: "Decode and analyze the payload; common for embedded executables.",
          tags: ["encoding", "uuencode"],
        })
      );
    }
  }

  // Large base64 blocks
  const b64Regex = /[A-Za-z0-9+/\n\r]{80,}={0,2}/g;
  const text = new TextDecoder("latin1").decode(data);
  let b64Match: RegExpExecArray | null;
  let b64Hits = 0;
  while ((b64Match = b64Regex.exec(text)) !== null && b64Hits < 3) {
    const len = b64Match[0].replace(/[\n\r]/g, "").length;
    if (len >= 120) {
      b64Hits++;
      const off = b64Match.index;
      findings.push(
        makeFinding("embedded_content", "base64_block", {
          description: `Large base64 block (${len} bytes) at 0x${off.toString(16).toUpperCase()}.`,
          severity: "Medium",
          confidence: "Medium",
          detection: "suspicious",
          offset: off,
          length: b64Match[0].length,
          evidence: [`length=${len}`],
          recommendation: "Decode the block and identify what it contains before opening or executing.",
          tags: ["encoding", "base64"],
        })
      );
    }
  }

  return {
    summary: { script_fragments: scriptFragments },
    findings,
  };
}
