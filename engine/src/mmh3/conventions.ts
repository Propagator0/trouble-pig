/**
 * mmh3 hashing conventions for Trouble Pig.
 *
 * TWO conventions exist. Both are always emitted. Both are always labeled.
 * A bare "mmh3" without a convention label is never emitted anywhere.
 *
 * mmh3_shodan_fofa  — hash of the favicon base64-encoded with RFC-2045 line
 *                     wrapping (76 chars per line, trailing newline).
 *                     Used by Shodan (http.favicon.hash) and FOFA (icon_hash).
 *
 * mmh3_raw          — hash of the raw bytes.
 *                     Used by some other tools and indices.
 *
 * Both are emitted signed (int32) and unsigned (uint32).
 */

import { murmurhash3_x86_32, toUnsigned32 } from "./murmurhash3.js";

/**
 * RFC-2045 base64: newline every 76 characters, trailing newline.
 * This is the wrapping Shodan and FOFA use to compute favicon hashes.
 *
 * WARNING: plain btoa() produces unwrapped base64. This function
 * adds the line breaks. Getting this wrong produces a plausible hash
 * that matches nothing in any index — the single highest-cost silent
 * failure in the whole pivot feature.
 */
export function b64Rfc2045(data: Uint8Array): Uint8Array {
  // btoa path (browser + bun)
  let raw = "";
  for (let i = 0; i < data.length; i += 0x8000) {
    raw += String.fromCharCode(...data.subarray(i, i + 0x8000));
  }
  const b64 = btoa(raw);

  // Insert \n every 76 characters + trailing \n
  let wrapped = "";
  for (let i = 0; i < b64.length; i += 76) {
    wrapped += b64.slice(i, i + 76) + "\n";
  }
  return new TextEncoder().encode(wrapped);
}

export interface Mmh3HashSet {
  /** Shodan / FOFA convention. Hash of RFC-2045 base64. Signed int32. */
  mmh3_shodan_fofa_signed: number;
  /** Unsigned mirror of mmh3_shodan_fofa_signed. */
  mmh3_shodan_fofa_unsigned: number;
  /** Hash of raw bytes. Signed int32. */
  mmh3_raw_signed: number;
  /** Unsigned mirror of mmh3_raw_signed. */
  mmh3_raw_unsigned: number;
}

/**
 * Compute all four mmh3 values for a favicon/icon byte array.
 * Always call this; never emit a partial set.
 */
export function mmh3All(data: Uint8Array): Mmh3HashSet {
  const wrapped = b64Rfc2045(data);
  const shodan = murmurhash3_x86_32(wrapped);
  const raw = murmurhash3_x86_32(data);
  return {
    mmh3_shodan_fofa_signed:   shodan,
    mmh3_shodan_fofa_unsigned: toUnsigned32(shodan),
    mmh3_raw_signed:           raw,
    mmh3_raw_unsigned:         toUnsigned32(raw),
  };
}
