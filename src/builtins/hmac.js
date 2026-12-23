// L087-hmac: crypto.hmac.md5, .sha1, .sha256, .sha512, crypto.hmac.equal. Its row is in DESIGN.md "Leaves".
//
// OPA's topdown/crypto.go: each crypto.hmac.<algorithm>(message, key) answers the HMAC of the message's bytes
// under the key's bytes, in lowercase hex; crypto.hmac.equal(x, y) hex-decodes both sides (Go's encoding/hex,
// errors and all) and compares the decoded bytes. The digests come from L086's `digest`, `crypto` being banned.
// A string that a decoder produced from bytes that are not UTF-8 keeps those bytes (core/kept-bytes.js), so the
// MAC is over the bytes OPA's Go string would hold, not over the replacement characters it reads as.

import { keptBytes } from '../core/kept-bytes.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { digest } from './hashes.js';

// The block size each digest compresses: 64 bytes, except SHA-512's 128 (RFC 2104 section 2).
const BLOCK = { md5: 64, sha1: 64, sha256: 64, sha512: 128 };

/**
 * The HMAC (a Uint8Array) of the bytes `message` under the bytes `key`, for `algorithm`
 * ('md5', 'sha1', 'sha256' or 'sha512'): a key longer than the block is hashed first, then the key padded to the
 * block is XORed with the inner pad 0x36 and the outer pad 0x5c around the two digest passes.
 */
export function hmac(algorithm, key, message) {
  const size = BLOCK[algorithm];
  let block = [...key];
  if (block.length > size) block = digest(algorithm, block);
  while (block.length < size) block.push(0);
  const inner = digest(algorithm, [...block.map((b) => b ^ 0x36), ...message]);
  return Uint8Array.from(digest(algorithm, [...block.map((b) => b ^ 0x5c), ...inner]));
}

// A string's UTF-8 bytes, written out by code point range: below 0x80 one byte, then two, three or four bytes
// whose leading byte carries the range's marker bits and whose rest carry six bits apiece.
function utf8Bytes(text) {
  const bytes = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else {
      bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    }
  }
  return bytes;
}

// The bytes of the string operand at `pos`: the ones a decoder kept for it, else its characters in UTF-8.
function operandBytes(bctx, pos, value) {
  const text = operandOf(bctx.name, pos, value, 'string');
  return keptBytes(bctx, text) ?? utf8Bytes(text);
}

const DIGITS = '0123456789abcdef';

function hexText(bytes) {
  let out = '';
  for (const b of bytes) out += DIGITS[b >> 4] + DIGITS[b & 15];
  return out;
}

// One hex digit's value, either case, or -1 for any other byte.
function digitValue(byte) {
  if (byte >= 48 && byte <= 57) return byte - 48;
  if (byte >= 97 && byte <= 102) return byte - 87;
  if (byte >= 65 && byte <= 70) return byte - 55;
  return -1;
}

// Go's encoding/hex refusal of a byte, in its words: the code point, and the character itself when printable.
function refuseByte(name, byte) {
  const point = `U+${byte.toString(16).toUpperCase().padStart(4, '0')}`;
  const shown = byte >= 0x20 && byte !== 0x7f && !(byte >= 0x80 && byte < 0xa0) && byte !== 0xad;
  throw builtinError(name, `encoding/hex: invalid byte: ${point}${shown ? ` '${String.fromCharCode(byte)}'` : ''}`);
}

// The bytes a hex string stands for, as Go's hex.DecodeString reads it: pairs of digits, an odd trailing digit
// refused after the pairs, the first bad byte named.
function hexBytes(bctx, pos, value) {
  const src = operandBytes(bctx, pos, value);
  const out = [];
  let i = 0;
  for (; i + 1 < src.length; i += 2) {
    const hi = digitValue(src[i]);
    if (hi < 0) refuseByte(bctx.name, src[i]);
    const lo = digitValue(src[i + 1]);
    if (lo < 0) refuseByte(bctx.name, src[i + 1]);
    out.push(hi * 16 + lo);
  }
  if (i < src.length) {
    if (digitValue(src[i]) < 0) refuseByte(bctx.name, src[i]);
    throw builtinError(bctx.name, 'encoding/hex: odd length hex string');
  }
  return out;
}

for (const algorithm of ['md5', 'sha1', 'sha256', 'sha512']) {
  defineBuiltin(`crypto.hmac.${algorithm}`, {
    fn: ([message, key], bctx) => hexText(hmac(algorithm, operandBytes(bctx, 2, key), operandBytes(bctx, 1, message))),
  });
}

defineBuiltin('crypto.hmac.equal', {
  fn: ([x, y], bctx) => {
    const a = hexBytes(bctx, 1, x);
    const b = hexBytes(bctx, 2, y);
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  },
});
