/**
 * engine/tests/parity/parity.test.ts  (WIRED — replace the Phase 0 stub version)
 *
 * T7 parity runner, now calling the real engine.
 * Wire this in once engine/src/index.ts is in place.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parityDiff } from "../../src/serializer/canonical.js";
import { analyzeToJson } from "../../src/index.js";

const ROOT = join(__dirname, "../../..");
const CORPUS   = join(ROOT, "fixtures/corpus");
const EXPECTED = join(ROOT, "fixtures/expected");

const FIXTURES = [
  "normal_16x16",
  "appended_pe",
  "appended_zip",
  "bad_png_crc",
  "corrupted_header",
  "truncated",
];

describe("T7 parity — engine vs oracle (Phase 1)", () => {
  for (const name of FIXTURES) {
    it(`${name}.ico`, async () => {
      const expectedJson = readFileSync(join(EXPECTED, name + ".json"), "utf-8");
      // Node Buffers can be views into a shared pool; .buffer alone is the whole pool.
      const raw  = readFileSync(join(CORPUS, name + ".ico"));
      const data = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

      const actualJson = await analyzeToJson(name + ".ico", data);

      const diff = parityDiff(expectedJson, actualJson);
      if (diff) {
        throw new Error(
          `Parity failure for ${name}.ico:\n${diff}\n` +
          `Fix the engine output to match the oracle. Do NOT patch the expected/ file.`
        );
      }
    });
  }
});
