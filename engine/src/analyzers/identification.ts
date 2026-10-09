/**
 * engine/src/analyzers/identification.ts
 * Port of oracle/unicon/analyzers/identification.py
 */

import type { Finding, EngineConfig } from "../types.js";
import { makeFinding } from "./finding-factory.js";
import { looksLikeIco } from "../codec/ico-parser.js";

function detectType(data: Uint8Array): { kind: string; mime: string; description: string } {
  if (!data.length) return { kind: "empty", mime: "application/x-empty", description: "Empty file" };
  if (data[0] === 0x89 && data[1] === 0x50 && data[2] === 0x4e && data[3] === 0x47)
    return { kind: "png", mime: "image/png", description: "PNG image" };
  if (data[0] === 0x47 && data[1] === 0x49 && data[2] === 0x46)
    return { kind: "gif", mime: "image/gif", description: "GIF image" };
  if (data[0] === 0xff && data[1] === 0xd8 && data[2] === 0xff)
    return { kind: "jpeg", mime: "image/jpeg", description: "JPEG image" };
  if (data[0] === 0x52 && data[1] === 0x49 && data[2] === 0x46 && data[3] === 0x46 &&
      data.length >= 12 && data[8] === 0x57 && data[9] === 0x45 && data[10] === 0x42 && data[11] === 0x50)
    return { kind: "webp", mime: "image/webp", description: "WebP image" };
  if (data[0] === 0x42 && data[1] === 0x4d)
    return { kind: "bmp", mime: "image/bmp", description: "BMP image" };
  if (data[0] === 0x00 && data[1] === 0x00 && (data[2] === 0x01 || data[2] === 0x02) && data[3] === 0x00)
    return { kind: "ico", mime: "image/x-icon", description: "ICO/CUR container" };
  if (data[0] === 0x1f && data[1] === 0x8b)
    return { kind: "gzip", mime: "application/gzip", description: "GZIP archive" };
  if (data[0] === 0x50 && data[1] === 0x4b)
    return { kind: "zip", mime: "application/zip", description: "ZIP archive" };
  if (data[0] === 0x4d && data[1] === 0x5a)
    return { kind: "pe", mime: "application/x-msdownload", description: "PE/COFF executable" };
  if (data[0] === 0x7f && data[1] === 0x45 && data[2] === 0x4c && data[3] === 0x46)
    return { kind: "elf", mime: "application/x-elf", description: "ELF executable" };
  if (data[0] === 0x25 && data[1] === 0x50 && data[2] === 0x44 && data[3] === 0x46)
    return { kind: "pdf", mime: "application/pdf", description: "PDF document" };
  return { kind: "unknown", mime: "application/octet-stream", description: "Unknown / unrecognized" };
}

const EXTENSION_KINDS: Record<string, Set<string>> = {
  ".ico": new Set(["ico", "png", "bmp"]),
  ".cur": new Set(["ico"]),
  ".png": new Set(["png"]),
  ".jpg": new Set(["jpeg"]),
  ".jpeg": new Set(["jpeg"]),
  ".gif": new Set(["gif"]),
  ".bmp": new Set(["bmp"]),
  ".webp": new Set(["webp"]),
};

export function identify(
  filename: string,
  data: Uint8Array,
  _cfg?: EngineConfig
): { identity: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  const extMatch = filename.match(/\.[^.]+$/);
  const ext = extMatch ? extMatch[0].toLowerCase() : "";
  const detected = detectType(data);
  const magic = [...data.subarray(0, 16)].map((b) => b.toString(16).padStart(2, "0")).join(" ");

  const identity: Record<string, unknown> = {
    filename,
    name: filename,
    extension: ext,
    size: data.length,
    magic_hex: magic,
    mime_by_extension: ext === ".ico" ? "image/x-icon" : ext === ".png" ? "image/png" : "application/octet-stream",
    mime_detected: detected.mime,
    detected_type: detected.kind,
    detected_description: detected.description,
    is_ico_container: looksLikeIco(data),
    detected_format: detected.kind === "ico" ? "ico"
      : detected.kind === "png" ? "png"
      : detected.kind === "gif" ? "gif"
      : detected.kind === "webp" ? "webp"
      : detected.kind === "jpeg" ? "png" // treat as raster
      : "unknown",
    declared_extension: ext || null,
    mime_by_magic: detected.mime,
    is_polyglot_suspect: false,
    sniff_confidence: detected.kind !== "unknown" ? "high" : "low",
  };

  // Extension mismatch
  if (ext && detected.kind !== "unknown") {
    const expectedKinds = EXTENSION_KINDS[ext];
    if (expectedKinds && !expectedKinds.has(detected.kind)) {
      findings.push(
        makeFinding("identification", "extension_mismatch", {
          description:
            `File extension '${ext}' suggests ${[...expectedKinds].join("/")} but magic bytes ` +
            `indicate ${detected.kind} (${detected.description}). Extension mismatch is a common obfuscation tactic.`,
          severity: "Medium",
          confidence: "High",
          detection: "detected",
          evidence: [`extension=${ext}`, `detected=${detected.kind}`, `magic=${magic}`],
          recommendation: `Rename or quarantine the file; treat its content type as ${detected.mime}.`,
          tags: ["mismatch", "obfuscation"],
        })
      );
      (identity as Record<string, unknown>).is_polyglot_suspect = true;
    }
  }

  // .ico extension but unknown magic
  if (detected.kind === "unknown" && (ext === ".ico" || ext === ".cur")) {
    findings.push(
      makeFinding("identification", "unrecognized_magic_for_icon_extension", {
        description:
          `File carries the '${ext}' extension but its magic bytes do not match any known icon/container signature. ` +
          `May be a mislabeled file, a corrupted icon, or a deliberately obfuscated payload.`,
        severity: "High",
        confidence: "Medium",
        detection: "suspicious",
        evidence: [`magic=${magic}`],
        recommendation: "Inspect raw bytes; do not render or open with icon tooling.",
        tags: ["magic", "mismatch"],
      })
    );
  }

  return { identity, findings };
}
