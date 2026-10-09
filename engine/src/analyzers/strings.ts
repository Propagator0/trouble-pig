/**
 * engine/src/analyzers/strings.ts
 * Port of oracle/unicon/analyzers/strings.py
 * ASCII/UTF-16LE string extraction and categorization.
 */

import type { Finding, EngineConfig } from "../types.js";
import { makeFinding } from "./finding-factory.js";
import { shannonEntropy } from "./entropy.js";

const URL_RE    = /[A-Za-z][A-Za-z0-9+.\-]*:\/\/[^\s"'<>]{4,}/;
const DOMAIN_RE = /\b([a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}(?=[\s/"'<>]|$)/;
const IPV4_RE   = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6_RE   = /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/;
const EMAIL_RE  = /[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/;
const WIN_PATH_RE = /[A-Za-z]:\\[A-Za-z0-9_\-\\.\s]+\.[A-Za-z0-9]{1,8}/;
const POSIX_PATH_RE = /(?:\/[A-Za-z0-9_\-.]+){2,}/;
const REGKEY_RE = /HK(?:LM|CU|CR|U|CC)\\[A-Za-z0-9_\-\\. ]+/;
const POWERSHELL_RE = /(?:powershell|Invoke-[A-Za-z]+|IEX|^-enc\b|-EncodedCommand|DownloadString|Net\.WebClient|System\.Reflection)/i;
const SHELL_RE  = /(?:\/bin\/(?:ba)?sh|\/bin\/bash|cmd\.exe|\/usr\/bin\/(?:env|python|perl))/i;
const JS_RE     = /(?:eval\(|Function\(|document\.|window\.|XMLHttpRequest|fetch\(|navigator\.|localStorage|\.cookie|WebSocket|importScripts?)/;
const BASE64_RE = /[A-Za-z0-9+/]{40,}={0,2}/;
const HEX_RE    = /(?:[0-9a-fA-F]{2}\s?){20,}/;

const SUSPICIOUS_KEYWORDS = [
  "download", "payload", "exec", "system", "cmd", "shell",
  "reverse", "backdoor", "malware", "rootkit", "keylog",
  "base64", "fromCharCode", "powershell", "wscript", "cscript",
  "regsvr32", "mshta", "rundll32", "certutil", "bitsadmin",
];

interface StringHit {
  offset: number;
  text: string;
  length: number;
  categories: string[];
}

function asciiStrings(data: Uint8Array, minLen: number): Array<[number, string]> {
  const out: Array<[number, string]> = [];
  let start = -1;
  let buf = "";
  for (let i = 0; i < data.length; i++) {
    const b = data[i];
    if ((b >= 32 && b < 127) || b === 9 || b === 10 || b === 13) {
      if (start === -1) { start = i; buf = ""; }
      buf += String.fromCharCode(b);
    } else {
      if (start !== -1 && buf.length >= minLen) out.push([start, buf]);
      start = -1; buf = "";
    }
  }
  if (start !== -1 && buf.length >= minLen) out.push([start, buf]);
  return out;
}

function utf16leStrings(data: Uint8Array, minLen: number): Array<[number, string]> {
  const out: Array<[number, string]> = [];
  let i = 0;
  while (i + 1 < data.length) {
    if (data[i + 1] === 0 && data[i] >= 32 && data[i] < 127) {
      let start = i;
      let buf = "";
      while (i + 1 < data.length && data[i + 1] === 0 && data[i] >= 32 && data[i] < 127) {
        buf += String.fromCharCode(data[i]);
        i += 2;
      }
      if (buf.length >= minLen) out.push([start, buf]);
    } else {
      i++;
    }
  }
  return out;
}

/**
 * Python repr() of a str, as the oracle prints samples with {text!r}.
 * Extracted strings are printable ASCII plus \t \n \r, so only those
 * escapes, the backslash and the quote need handling.
 */
function pyRepr(s: string): string {
  const q = s.includes("'") && !s.includes('"') ? '"' : "'";
  let out = "";
  for (const ch of s) {
    if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (ch === q) out += "\\" + q;
    else out += ch;
  }
  return q + out + q;
}

function categorize(s: string): string[] {
  const cats: string[] = [];
  if (URL_RE.test(s)) cats.push("url");
  if (EMAIL_RE.test(s)) cats.push("email");
  if (IPV4_RE.test(s)) cats.push("ipv4");
  if (IPV6_RE.test(s)) cats.push("ipv6");
  if (DOMAIN_RE.test(s) && !EMAIL_RE.test(s)) cats.push("domain");
  if (WIN_PATH_RE.test(s)) cats.push("win_path");
  if (POSIX_PATH_RE.test(s)) cats.push("posix_path");
  if (REGKEY_RE.test(s)) cats.push("registry");
  if (POWERSHELL_RE.test(s)) cats.push("powershell");
  if (SHELL_RE.test(s)) cats.push("shell");
  if (JS_RE.test(s)) cats.push("javascript");
  if (BASE64_RE.test(s)) cats.push("base64");
  if (HEX_RE.test(s)) cats.push("hex_blob");
  const sLow = s.toLowerCase();
  for (const kw of SUSPICIOUS_KEYWORDS) {
    if (sLow.includes(kw)) { cats.push("suspicious_keyword"); break; }
  }
  // char entropy
  const enc = new TextEncoder().encode(s);
  const ent = shannonEntropy(enc);
  if (ent >= 5.5 && s.length >= 40) cats.push("high_entropy_string");
  return cats;
}

const SEV_MAP: Record<string, "High" | "Medium" | "Low" | "Informational"> = {
  powershell: "High", shell: "High", javascript: "Medium",
  url: "Medium", base64: "Medium", hex_blob: "Medium",
  high_entropy_string: "Medium", suspicious_keyword: "Medium",
  registry: "Medium", win_path: "Low", posix_path: "Low",
  ipv4: "Low", ipv6: "Low", email: "Low", domain: "Low",
};

export function analyzeStrings(
  data: Uint8Array,
  cfg: EngineConfig
): { summary: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  const minLen = cfg.minStringLength;

  const ascii = asciiStrings(data, minLen);
  const utf16 = utf16leStrings(data, minLen);

  const hits: StringHit[] = [];
  for (const [off, s] of ascii) {
    const cats = categorize(s);
    if (!cats.length && s.length < 16) continue;
    hits.push({ offset: off, text: s, length: s.length, categories: cats });
  }
  for (const [off, s] of utf16) {
    const cats = categorize(s);
    if (!cats.length) continue;
    hits.push({ offset: off, text: s, length: s.length, categories: ["utf16le", ...cats] });
  }

  const byCategory: Record<string, StringHit[]> = {};
  for (const h of hits) {
    for (const c of h.categories) {
      (byCategory[c] ??= []).push(h);
    }
  }

  const SUSPICIOUS_CATS = new Set([
    "url", "email", "ipv4", "ipv6", "powershell", "shell", "javascript",
    "registry", "base64", "hex_blob", "suspicious_keyword", "high_entropy_string",
    "win_path", "posix_path",
  ]);

  // Sorted to match the oracle (which sorts its set for deterministic order)
  for (const cat of [...SUSPICIOUS_CATS].sort()) {
    const bucket = (byCategory[cat] ?? []).slice(0, cfg.maxStringsReported);
    if (!bucket.length) continue;
    const sample = bucket.slice(0, 5)
      .map((h) => `0x${h.offset.toString(16).toUpperCase()}: ${pyRepr(h.text.slice(0, 80))}`)
      .join("; ");
    const sev = SEV_MAP[cat] ?? "Informational";
    findings.push(
      makeFinding("strings", `${cat}_strings`, {
        description:
          `Found ${(byCategory[cat] ?? []).length} ${cat.replace(/_/g, " ")} strings. ` +
          `Top samples (truncated): ${sample}`,
        severity: sev,
        confidence: ["base64", "hex_blob", "high_entropy_string"].includes(cat) ? "Medium" : "High",
        detection: ["powershell", "shell", "javascript"].includes(cat) ? "suspicious" : "detected",
        evidence: [`count=${(byCategory[cat] ?? []).length}`, sample],
        recommendation: "Trace each hit's offset; extract the surrounding context to determine intent.",
        tags: ["strings", cat],
      })
    );
  }

  const summary: Record<string, unknown> = {
    total_strings: hits.length,
    ascii_strings: ascii.length,
    utf16le_strings: utf16.length,
    by_category: Object.fromEntries(Object.entries(byCategory).map(([c, v]) => [c, v.length])),
    samples: Object.fromEntries(
      Object.entries(byCategory).map(([c, v]) => [
        c,
        v.slice(0, 20).map((h) => ({ offset: h.offset, text: h.text.slice(0, 200), length: h.length })),
      ])
    ),
  };

  return { summary, findings };
}
