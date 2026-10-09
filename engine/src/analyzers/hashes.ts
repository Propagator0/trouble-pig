/**
 * engine/src/analyzers/hashes.ts
 * Cryptographic hashing — SHA-256, SHA-1, MD5 via WebCrypto.
 * MD5 and SHA-1 are included for legacy cross-reference only.
 */

import type { HashSet, EngineConfig } from "../types.js";

// ── WebCrypto wrappers ────────────────────────────────────────────────────

async function digest(algo: string, data: Uint8Array): Promise<string> {
  // Pass the view itself: data.buffer would hash the whole backing buffer,
  // ignoring byteOffset/byteLength (wrong for subarray resources).
  const buf = await crypto.subtle.digest(algo, data as Uint8Array<ArrayBuffer>);
  return [...new Uint8Array(buf)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// MD5 and SHA-1 are not supported by WebCrypto in all environments.
// Provide a pure-JS MD5 fallback (RFC 1321) and SHA-1 via SubtleCrypto.

// Pure-JS MD5 — no external dependency needed, matches Python hashlib.md5
function md5(data: Uint8Array): string {
  // RFC 1321 reference implementation translated to TypeScript
  function safe_add(x: number, y: number): number {
    return (x + y) | 0;
  }
  function bit_rol(num: number, cnt: number): number {
    return (num << cnt) | (num >>> (32 - cnt));
  }
  function md5_cmn(q: number, a: number, b: number, x: number, s: number, t: number) {
    return safe_add(bit_rol(safe_add(safe_add(a, q), safe_add(x, t)), s), b);
  }
  function ff(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
    return md5_cmn((b & c) | (~b & d), a, b, x, s, t);
  }
  function gg(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
    return md5_cmn((b & d) | (c & ~d), a, b, x, s, t);
  }
  function hh(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
    return md5_cmn(b ^ c ^ d, a, b, x, s, t);
  }
  function ii(a: number, b: number, c: number, d: number, x: number, s: number, t: number) {
    return md5_cmn(c ^ (b | ~d), a, b, x, s, t);
  }

  // Pad
  const len8 = data.length;
  const len32 = (Math.ceil((len8 + 9) / 64) * 64) / 4;
  const m = new Int32Array(len32);
  for (let i = 0; i < len8; i++) m[i >> 2] |= data[i] << ((i % 4) * 8);
  m[len8 >> 2] |= 0x80 << ((len8 % 4) * 8);
  m[len32 - 2] = len8 * 8;
  m[len32 - 1] = 0;

  let [a, b, c, d] = [0x67452301, -0x10325477, -0x67452302, 0x10325476];
  for (let i = 0; i < len32; i += 16) {
    const [aa, bb, cc, dd] = [a, b, c, d];
    a = ff(a,b,c,d,m[i],7,-0x28955b88); d = ff(d,a,b,c,m[i+1],12,-0x173848aa); c = ff(c,d,a,b,m[i+2],17,0x242070db); b = ff(b,c,d,a,m[i+3],22,-0x3e423112);
    a = ff(a,b,c,d,m[i+4],7,-0xa83f051); d = ff(d,a,b,c,m[i+5],12,0x4787c62a); c = ff(c,d,a,b,m[i+6],17,-0x57cfb9ed); b = ff(b,c,d,a,m[i+7],22,-0x2b96aff);
    a = ff(a,b,c,d,m[i+8],7,0x698098d8); d = ff(d,a,b,c,m[i+9],12,-0x74bb0851); c = ff(c,d,a,b,m[i+10],17,-0xa44f);  b = ff(b,c,d,a,m[i+11],22,-0x76a32842);
    a = ff(a,b,c,d,m[i+12],7,0x6b901122); d = ff(d,a,b,c,m[i+13],12,-0x2678e6d); c = ff(c,d,a,b,m[i+14],17,-0x5986bc72); b = ff(b,c,d,a,m[i+15],22,0x49b40821);
    a = gg(a,b,c,d,m[i+1],5,-0x9e1da9e); d = gg(d,a,b,c,m[i+6],9,-0x3fbf4cc0); c = gg(c,d,a,b,m[i+11],14,0x265e5a51); b = gg(b,c,d,a,m[i],20,-0x16493856);
    a = gg(a,b,c,d,m[i+5],5,-0x29d0efa3); d = gg(d,a,b,c,m[i+10],9,0x2441453); c = gg(c,d,a,b,m[i+15],14,-0x275e197f); b = gg(b,c,d,a,m[i+4],20,-0x182c0438);
    a = gg(a,b,c,d,m[i+9],5,0x21e1cde6); d = gg(d,a,b,c,m[i+14],9,-0x3cc8f82a); c = gg(c,d,a,b,m[i+3],14,-0xb2af279); b = gg(b,c,d,a,m[i+8],20,0x455a14ed);
    a = gg(a,b,c,d,m[i+13],5,-0x561c16fb); d = gg(d,a,b,c,m[i+2],9,-0x3105c08); c = gg(c,d,a,b,m[i+7],14,0x676f02d9); b = gg(b,c,d,a,m[i+12],20,-0x72d5b376);
    a = hh(a,b,c,d,m[i+5],4,-0x5c6be); d = hh(d,a,b,c,m[i+8],11,-0x788e097f); c = hh(c,d,a,b,m[i+11],16,0x6d9d6122); b = hh(b,c,d,a,m[i+14],23,-0x21ac7f4);
    a = hh(a,b,c,d,m[i+1],4,-0x5b4115bc); d = hh(d,a,b,c,m[i+4],11,0x4bdecfa9); c = hh(c,d,a,b,m[i+7],16,-0x944b4a0); b = hh(b,c,d,a,m[i+10],23,-0x41404390);
    a = hh(a,b,c,d,m[i+13],4,0x289b7ec6); d = hh(d,a,b,c,m[i],11,-0x155ed806); c = hh(c,d,a,b,m[i+3],16,-0x2b10cf7b); b = hh(b,c,d,a,m[i+6],23,0x4881d05);
    a = hh(a,b,c,d,m[i+9],4,-0x262b2fc7); d = hh(d,a,b,c,m[i+12],11,-0x1924661b); c = hh(c,d,a,b,m[i+15],16,0x1fa27cf8); b = hh(b,c,d,a,m[i+2],23,-0x3b53a99b);
    a = ii(a,b,c,d,m[i],6,-0xbd6ddbc); d = ii(d,a,b,c,m[i+7],10,0x432aff97); c = ii(c,d,a,b,m[i+14],15,-0x546bdc59); b = ii(b,c,d,a,m[i+5],21,-0x36c5fc7);
    a = ii(a,b,c,d,m[i+12],6,0x655b59c3); d = ii(d,a,b,c,m[i+3],10,-0x70f3336e); c = ii(c,d,a,b,m[i+10],15,-0x100b83); b = ii(b,c,d,a,m[i+1],21,-0x7a7ba22f);
    a = ii(a,b,c,d,m[i+8],6,0x6fa87e4f); d = ii(d,a,b,c,m[i+15],10,-0x1d31920); c = ii(c,d,a,b,m[i+6],15,-0x5cfebcec); b = ii(b,c,d,a,m[i+13],21,0x4e0811a1);
    a = ii(a,b,c,d,m[i+4],6,-0x8ac817e); d = ii(d,a,b,c,m[i+11],10,-0x42c50dcb); c = ii(c,d,a,b,m[i+2],15,0x2ad7d2bb); b = ii(b,c,d,a,m[i+9],21,-0x14792c6f);
    a = safe_add(a, aa); b = safe_add(b, bb); c = safe_add(c, cc); d = safe_add(d, dd);
  }

  const result = new Int32Array([a, b, c, d]);
  return [...new Uint8Array(result.buffer)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// ── Public API ────────────────────────────────────────────────────────────

export async function computeHashes(
  data: Uint8Array,
  algorithms: string[] = ["sha256", "sha512", "sha1", "md5"]
): Promise<HashSet> {
  const out: HashSet = {};
  for (const algo of algorithms) {
    try {
      if (algo === "md5") {
        out.md5 = md5(data);
      } else if (algo === "sha1") {
        out.sha1 = await digest("SHA-1", data);
      } else if (algo === "sha256") {
        out.sha256 = await digest("SHA-256", data);
      } else if (algo === "sha512") {
        out.sha512 = await digest("SHA-512", data);
      }
    } catch {
      // Never block analysis on a hash failure
    }
  }
  return out;
}

export function hexpreview(data: Uint8Array, offset: number, len = 16): string {
  const end = Math.min(offset + len, data.length);
  return [...data.subarray(offset, end)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(" ");
}
