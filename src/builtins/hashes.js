// L086-hashes: crypto.md5, crypto.sha1, crypto.sha256 in plain JavaScript. Its row is
// in DESIGN.md "Leaves".
//
// OPA v1.23.0's three digests over the UTF-8 bytes of a string, answered as lowercase
// hex. The algorithms are RFC 1321 (MD5), FIPS 180-4 SHA-1 and SHA-256, written out
// here because the quality gate allows no host digest. digest(algorithm, bytes) is the
// shared export L087-hmac builds on: bytes is an array of byte values, the answer a
// Uint8Array.

import { operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const HEX = '0123456789abcdef';
const hexOf = (bytes) => [...bytes].map((b) => HEX[b >> 4] + HEX[b & 15]).join('');

// A string as UTF-8 bytes.
function utf8(text) {
  const out = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 + (cp >> 6), 0x80 + (cp % 64));
    else if (cp < 0x10000) {
      out.push(0xe0 + (cp >> 12), 0x80 + ((cp >> 6) % 64), 0x80 + (cp % 64));
    } else {
      out.push(
        0xf0 + (cp >> 18), 0x80 + ((cp >> 12) % 64),
        0x80 + ((cp >> 6) % 64), 0x80 + (cp % 64),
      );
    }
  }
  return out;
}

// Message padding shared by all three: 0x80, zeros to 56 mod 64, then the bit length
// as a 64-bit integer, little-endian for MD5 and big-endian for the SHAs.
function padded(bytes, littleEndian) {
  const out = [...bytes, 0x80];
  while (out.length % 64 !== 56) out.push(0);
  let bits = BigInt(bytes.length) * 8n;
  const length = [];
  for (let i = 0; i < 8; i += 1) {
    length.push(Number(bits & 0xffn));
    bits >>= 8n;
  }
  out.push(...(littleEndian ? length : length.reverse()));
  return out;
}

const rotl = (x, n) => (x << n) | (x >>> (32 - n));
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

const MD5_K = [
  0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
  0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
  0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
  0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
  0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
  0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
  0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
  0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
  0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
  0xeb86d391,
];
const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

function md5(bytes) {
  const data = padded(bytes, true);
  let [a0, b0, c0, d0] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  for (let block = 0; block < data.length; block += 64) {
    const m = [];
    for (let i = 0; i < 16; i += 1) {
      const j = block + i * 4;
      m.push(data[j] | (data[j + 1] << 8) | (data[j + 2] << 16) | (data[j + 3] << 24));
    }
    let [a, b, c, d] = [a0, b0, c0, d0];
    for (let i = 0; i < 64; i += 1) {
      let f;
      let g;
      if (i < 16) { f = (b & c) | (~b & d); g = i; } else if (i < 32) {
        f = (d & b) | (~d & c); g = (5 * i + 1) % 16;
      } else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; } else {
        f = c ^ (b | ~d); g = (7 * i) % 16;
      }
      const sum = (a + f + MD5_K[i] + m[g]) | 0;
      [a, d, c, b] = [d, c, b, (b + rotl(sum, MD5_S[i])) | 0];
    }
    a0 = (a0 + a) | 0; b0 = (b0 + b) | 0; c0 = (c0 + c) | 0; d0 = (d0 + d) | 0;
  }
  const out = [];
  for (const word of [a0, b0, c0, d0]) {
    for (let i = 0; i < 4; i += 1) out.push((word >> (8 * i)) & 0xff);
  }
  return new Uint8Array(out);
}

// The 80-word schedule both SHAs expand a block into, SHA-1 rotating each word.
function schedule(data, block, rotate) {
  const w = [];
  for (let i = 0; i < 16; i += 1) {
    const j = block + i * 4;
    w.push((data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | data[j + 3]);
  }
  for (let i = 16; i < 80; i += 1) {
    const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
    w.push(rotate ? rotl(x, 1) : x);
  }
  return w;
}

function sha1(bytes) {
  const data = padded(bytes, false);
  let h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  for (let block = 0; block < data.length; block += 64) {
    const w = schedule(data, block, true);
    let [a, b, c, d, e] = h;
    for (let i = 0; i < 80; i += 1) {
      let f;
      let k;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; } else if (i < 40) {
        f = b ^ c ^ d; k = 0x6ed9eba1;
      } else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; } else {
        f = b ^ c ^ d; k = 0xca62c1d6;
      }
      const temp = (rotl(a, 5) + f + e + k + w[i]) | 0;
      [e, d, c, b, a] = [d, c, rotl(b, 30), a, temp];
    }
    h = h.map((word, i) => (word + [a, b, c, d, e][i]) | 0);
  }
  const out = [];
  for (const word of h) {
    for (let i = 3; i >= 0; i -= 1) out.push((word >> (8 * i)) & 0xff);
  }
  return new Uint8Array(out);
}

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
  0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
  0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
  0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
  0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
  0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
  0xc67178f2,
];

function sha256(bytes) {
  const data = padded(bytes, false);
  let h = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ];
  for (let block = 0; block < data.length; block += 64) {
    const w = schedule(data, block, false).slice(0, 64);
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + s1 + ch + SHA256_K[i] + w[i]) | 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) | 0;
      [hh, g, f, e, d, c, b, a] = [g, f, e, (d + temp1) | 0, c, b, a, (temp1 + temp2) | 0];
    }
    h = h.map((word, i) => (word + [a, b, c, d, e, f, g, hh][i]) | 0);
  }
  const out = [];
  for (const word of h) {
    for (let i = 3; i >= 0; i -= 1) out.push((word >> (8 * i)) & 0xff);
  }
  return new Uint8Array(out);
}

const ALGORITHMS = { md5, sha1, sha256 };

// digest(algorithm, bytes): the digest (a Uint8Array) of `bytes` under md5, sha1 or sha256.
export function digest(algorithm, bytes) {
  return ALGORITHMS[algorithm]([...bytes]);
}

for (const algorithm of Object.keys(ALGORITHMS)) {
  const name = `crypto.${algorithm}`;
  defineBuiltin(name, {
    fn: ([value]) => {
      operandOf(name, 1, value, 'string');
      return hexOf(digest(algorithm, utf8(value)));
    },
  });
}
