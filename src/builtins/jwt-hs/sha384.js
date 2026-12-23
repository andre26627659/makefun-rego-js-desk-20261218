// L089-jwt-hs: SHA-384 (FIPS 180-4) over an array of bytes, for HS384. The SHA-512 family compression runs on
// 64-bit bigint words with SHA-384's own initial values, and the answer is the first 48 bytes of the state.
// The round constants are not tabulated: each is the fractional part of the cube root of one of the first
// eighty primes, scaled by 2^64, worked out once with integer arithmetic when first needed.

const MASK = (1n << 64n) - 1n;

// SHA-384's initial hash values (FIPS 180-4 section 5.3.4).
const INITIAL = [
  0xcbbb9d5dc1059ed8n, 0x629a292a367cd507n, 0x9159015a3070dd17n, 0x152fecd8f70e5939n,
  0x67332667ffc00b31n, 0x8eb44a8768581511n, 0xdb0c2e0d64f98fa7n, 0x47b5481dbefa4fa4n,
];

let constants = null;

// The first eighty primes, by trial division against the ones already found.
function firstPrimes() {
  const primes = [];
  for (let candidate = 2; primes.length < 80; candidate += 1) {
    if (primes.every((p) => candidate % p !== 0)) primes.push(candidate);
  }
  return primes;
}

// The integer cube root of `n` (a bigint), by Newton's method from above, then stepped to the exact floor.
function cubeRoot(n) {
  let x = 1n << BigInt(Math.ceil(n.toString(2).length / 3) + 1);
  for (;;) {
    const next = (2n * x + n / (x * x)) / 3n;
    if (next >= x) break;
    x = next;
  }
  while ((x + 1n) ** 3n <= n) x += 1n;
  while (x ** 3n > n) x -= 1n;
  return x;
}

// K[t]: the first 64 bits of the fractional part of the cube root of the t-th prime (FIPS 180-4 section 4.2.3).
function roundConstants() {
  if (constants === null) {
    constants = firstPrimes().map((p) => cubeRoot(BigInt(p) << 192n) & MASK);
  }
  return constants;
}

const rotate = (x, n) => ((x >> n) | (x << (64n - n))) & MASK;
const sum = (...words) => words.reduce((total, word) => (total + word) & MASK, 0n);

// The message padded to a whole number of 128-byte blocks: a 1 bit, zeros, and the bit length in 128 bits.
function paddedMessage(bytes) {
  const out = [...bytes, 0x80];
  while (out.length % 128 !== 112) out.push(0);
  let bits = BigInt(bytes.length) * 8n;
  const lengthField = new Array(16).fill(0);
  for (let i = 15; i >= 0 && bits > 0n; i -= 1) {
    lengthField[i] = Number(bits & 0xffn);
    bits >>= 8n;
  }
  return out.concat(lengthField);
}

// One 128-byte block folded into the state `h`, answering the new state.
function compress(h, block, k) {
  const w = [];
  for (let i = 0; i < 16; i += 1) {
    let word = 0n;
    for (let j = 0; j < 8; j += 1) word = (word << 8n) | BigInt(block[i * 8 + j]);
    w.push(word);
  }
  for (let t = 16; t < 80; t += 1) {
    const small0 = rotate(w[t - 15], 1n) ^ rotate(w[t - 15], 8n) ^ (w[t - 15] >> 7n);
    const small1 = rotate(w[t - 2], 19n) ^ rotate(w[t - 2], 61n) ^ (w[t - 2] >> 6n);
    w.push(sum(w[t - 16], small0, w[t - 7], small1));
  }
  const v = [...h];
  for (let t = 0; t < 80; t += 1) {
    const big1 = rotate(v[4], 14n) ^ rotate(v[4], 18n) ^ rotate(v[4], 41n);
    const choose = (v[4] & v[5]) ^ (~v[4] & MASK & v[6]);
    const temp1 = sum(v[7], big1, choose, k[t], w[t]);
    const big0 = rotate(v[0], 28n) ^ rotate(v[0], 34n) ^ rotate(v[0], 39n);
    const majority = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
    v.unshift(sum(temp1, big0, majority));
    v.pop();
    v[4] = sum(v[4], temp1);
  }
  return h.map((word, i) => sum(word, v[i]));
}

/** The SHA-384 digest (48 bytes, a plain array) of `bytes`, an array of numbers 0-255. */
export function sha384(bytes) {
  const k = roundConstants();
  const message = paddedMessage(bytes);
  let h = INITIAL;
  for (let off = 0; off < message.length; off += 128) {
    h = compress(h, message.slice(off, off + 128), k);
  }
  const out = [];
  for (const word of h.slice(0, 6)) {
    for (let shift = 56n; shift >= 0n; shift -= 8n) out.push(Number((word >> shift) & 0xffn));
  }
  return out;
}
