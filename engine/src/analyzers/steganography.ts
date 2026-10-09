/**
 * engine/src/analyzers/steganography.ts
 * Port of oracle/unicon/analyzers/steganography.py
 * Without numpy in the browser, we do bit-level analysis in pure JS.
 */

import type { Finding, EngineConfig } from "../types.js";
import { makeFinding } from "./finding-factory.js";

function decodePngPixels(data: Uint8Array): { r: Uint8Array; g: Uint8Array; b: Uint8Array; a: Uint8Array; count: number } | null {
  // Without Canvas API in a Web Worker, we can do minimal IDAT parsing for RGB/RGBA.
  // For now return null — the worker environment may or may not have createImageBitmap.
  // The oracle uses Pillow; the TS engine defers pixel decode to the UI thread.
  // Stego findings are generated only when pixel data is available.
  return null;
}

export function analyzeSteganography(
  _data: Uint8Array,
  parseResult: {
    resources: Array<{ index: number; kind: string; data: Uint8Array; width: number; height: number }>;
  } | null,
  cfg: EngineConfig
): { summary: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  const perResource: Record<string, unknown>[] = [];

  if (!parseResult) {
    return { summary: { per_resource: [], note: "No container" }, findings };
  }

  for (const rec of parseResult.resources) {
    const info: Record<string, unknown> = { index: rec.index, kind: rec.kind };
    // Pixel-level stego heuristics require decoded RGBA — deferred to UI thread.
    // Report what we CAN check structurally.
    perResource.push(info);
  }

  return { summary: { per_resource: perResource, note: "Pixel-level stego deferred to UI thread" }, findings };
}
