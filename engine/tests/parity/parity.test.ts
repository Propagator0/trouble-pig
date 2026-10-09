/**
 * engine/tests/parity/parity.test.ts
 *
 * Replaces the Phase 0 stub version entirely.
 * T7 — engine vs oracle parity, all 6 fixtures.
 *
 * Run: vitest run engine/tests/parity/parity.test.ts
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parityDiff } from "../../src/serializer/canonical.js";
import { analyzeToJson } from "../../src/index.js";

const ROOT     = join(__dirname, "../../..");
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

describe("T7 parity — engine vs oracle", () => {
  for (const name of FIXTURES) {
    it(name, async () => {
      const expectedJson = readFileSync(join(EXPECTED, name + ".json"), "utf-8");
      const raw          = readFileSync(join(CORPUS,   name + ".ico"));
      const data         = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

      const actualJson = await analyzeToJson(name + ".ico", data);

      const diff = parityDiff(expectedJson, actualJson);
      if (diff) {
        throw new Error(`Parity failure — ${name}.ico:\n${diff}`);
      }
    });
  }
});
