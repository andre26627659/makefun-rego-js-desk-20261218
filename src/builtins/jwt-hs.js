// L089-jwt-hs: io.jwt.verify_hs256, .verify_hs384, .verify_hs512. Its row is in DESIGN.md "Leaves".
//
// OPA's topdown/crypto.go: the token must split into three dot-separated sections, else the call fails with
// `encoded JWT must have 3 sections, found N`. The third section is the signature in unpadded base64url
// (Go's RawURLEncoding): padding, a character outside the alphabet, or a length no whole bytes make all mean
// the signature does not decode, and the answer is false rather than an error. Otherwise the answer is
// whether the signature equals the HMAC of the first two sections exactly as written, dot included, under
// the secret's bytes. The header's `alg` is never read: each builtin checks its own algorithm. HS256 and
// HS512 build on L087's `hmac`; HS384 needs SHA-384, which no earlier leaf exports, so it is computed in
// jwt-hs/sha384.js and MACed here. A string a decoder produced from bytes that are not UTF-8 keeps those
// bytes (core/kept-bytes.js), so both operands are read as the bytes OPA's Go strings would hold.

import { keptBytes } from '../core/kept-bytes.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { base64UrlDecode } from './base64-hex.js';
import { utf8Bytes } from './base64-hex/bytes.js';
import { hmac } from './hmac.js';
import { sha384 } from './jwt-hs/sha384.js';

// The bytes of the string operand at `pos`: the ones a decoder kept for it, else its characters in UTF-8.
function operandBytes(bctx, pos, value) {
  const text = operandOf(bctx.name, pos, value, 'string');
  return { text, bytes: keptBytes(bctx, text) ?? utf8Bytes(text) };
}

// HMAC-SHA-384 of `message` under `key` (byte arrays): SHA-384's block is 128 bytes, a longer key is hashed
// first, then the padded key is XORed with the inner and outer pads around the two passes (RFC 2104).
function mac384(key, message) {
  const block = key.length > 128 ? sha384(key) : [...key];
  while (block.length < 128) block.push(0);
  const inner = sha384([...block.map((b) => b ^ 0x36), ...message]);
  return sha384([...block.map((b) => b ^ 0x5c), ...inner]);
}

const MACS = {
  sha256: (key, message) => hmac('sha256', key, message),
  sha384: mac384,
  sha512: (key, message) => hmac('sha512', key, message),
};

// Whether `token` carries a valid `algorithm` signature under `secret`, in OPA's terms above.
function verify(algorithm, [token, secret], bctx) {
  const { text, bytes } = operandBytes(bctx, 1, token);
  const key = operandBytes(bctx, 2, secret).bytes;
  const sections = text.split('.');
  if (sections.length !== 3) {
    throw builtinError(bctx.name, `encoded JWT must have 3 sections, found ${sections.length}`);
  }
  const signature = sections[2].includes('=') ? null : base64UrlDecode(sections[2]);
  if (signature === null) return false;
  const signed = bytes.slice(0, bytes.lastIndexOf(0x2e));
  const expected = MACS[algorithm](key, signed);
  if (signature.length !== expected.length) return false;
  let difference = 0;
  for (let i = 0; i < expected.length; i += 1) difference |= signature[i] ^ expected[i];
  return difference === 0;
}

for (const algorithm of ['sha256', 'sha384', 'sha512']) {
  defineBuiltin(`io.jwt.verify_hs${algorithm.slice(3)}`, {
    fn: (operands, bctx) => verify(algorithm, operands, bctx),
  });
}
