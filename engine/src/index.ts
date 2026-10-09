/**
 * engine/src/index.ts  (replaces the Phase 1 inline version)
 *
 * Thin public API. All pipeline logic lives in pipeline/runner.ts.
 * This file is what the parity runner, the Web Worker, and the CLI import.
 */

import { runPipeline }  from "./pipeline/runner.js";
import { serialize }    from "./serializer/canonical.js";
import type { ForensicReport, EngineConfig } from "./types.js";

export { runPipeline, ENGINE_VERSION } from "./pipeline/runner.js";
export type { ForensicReport, EngineConfig } from "./types.js";

/**
 * Analyse a file and return a ForensicReport object.
 * Use this when you need to inspect the report programmatically.
 */
export async function analyze(
    filename: string,
    data: Uint8Array,
    config?: Partial<EngineConfig>
): Promise<ForensicReport> {
    return runPipeline(filename, data, config);
}

/**
 * Analyse a file and return canonical sigil/1 JSON.
 * This is what the parity runner calls.
 * Replace the stub in parity.test.ts with:
 *
 *   import { analyzeToJson } from "../../src/index.js";
 *   const actualJson = await analyzeToJson(filePath, data);
 */
export async function analyzeToJson(
    filename: string,
    data: Uint8Array,
    config?: Partial<EngineConfig>
): Promise<string> {
    const report = await runPipeline(filename, data, config);
    return serialize(report as unknown as Record<string, unknown>);
}
