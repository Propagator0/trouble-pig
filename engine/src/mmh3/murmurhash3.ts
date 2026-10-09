/**
 * Pure-TypeScript MurmurHash3 x86 32-bit.
 *
 * Matches the Python mmh3 package (mmh3.hash()) exactly.
 * Tested against calibration fixtures in fixtures/pivot_calibration/.
 *
 * Ref: https://github.com/aappleby/smhasher/blob/master/src/MurmurHash3.cpp
 */

function mul32(a: number, b: number): number {
  // JavaScript integers lose precision above 32 bits in plain multiply.
  // Split into 16-bit halves to stay within safe integer range.
  const ah = (a >>> 16) & 0xffff;
  const al = a & 0xffff;
  const bh = (b >>> 16) & 0xffff;
  const bl = b & 0xffff;
  // result = (ah*bl + al*bh) << 16 + al*bl  (mod 2^32)
  return (((ah * bl + al * bh) << 16) + al * bl) | 0;
}

function rotl32(x: number, r: number): number {
  return (x << r) | (x >>> (32 - r));
}

function fmix32(h: number): number {
  h ^= h >>> 16;
  h = mul32(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = mul32(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h;
}

/**
 * MurmurHash3 x86 32-bit over a byte array.
 * Returns a SIGNED 32-bit integer (matches Python mmh3.hash(data, signed=True)).
 */
export function murmurhash3_x86_32(data: Uint8Array, seed = 0): number {
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  const len = data.length;
  const nblocks = Math.floor(len / 4);

  let h1 = seed;

  // Body — 4-byte blocks
  for (let i = 0; i < nblocks; i++) {
    const p = i * 4;
    let k1 =
      (data[p] |
        (data[p + 1] << 8) |
        (data[p + 2] << 16) |
        (data[p + 3] << 24)) >>>
      0;

    k1 = mul32(k1, c1);
    k1 = rotl32(k1, 15);
    k1 = mul32(k1, c2);

    h1 ^= k1;
    h1 = rotl32(h1, 13);
    h1 = (mul32(h1, 5) + 0xe6546b64) | 0;
  }

  // Tail — remaining bytes
  const tail = nblocks * 4;
  let k1 = 0;

  switch (len & 3) {
    case 3:
      k1 ^= data[tail + 2] << 16;
    // fall through
    case 2:
      k1 ^= data[tail + 1] << 8;
    // fall through
    case 1:
      k1 ^= data[tail];
      k1 = mul32(k1, c1);
      k1 = rotl32(k1, 15);
      k1 = mul32(k1, c2);
      h1 ^= k1;
  }

  // Finalisation
  h1 ^= len;
  h1 = fmix32(h1);

  // Return as a SIGNED 32-bit integer (two's complement), matching Python mmh3
  return h1 | 0;
}

/**
 * Returns the unsigned mirror of a signed 32-bit hash value.
 */
export function toUnsigned32(n: number): number {
  return n >>> 0;
}
