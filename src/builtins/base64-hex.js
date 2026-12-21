// L070-base64-hex: base64.encode, .decode, .is_valid, base64url.encode,
// .encode_no_pad, .decode, hex.encode, .decode (UTF-8 bytes in strings). Its row is in
// DESIGN.md "Leaves".
//
// OPA v1.23.0 over Go's encoding/base64 and encoding/hex. A string's bytes are its UTF-8
// encoding; decoded bytes read back as a string the way Go ranges over one, each invalid
// UTF-8 byte becoming U+FFFD and consuming one byte. base64.decode is Go's StdEncoding:
// padding required, CR and LF ignored, anything else the builtin error
// `base64.decode: illegal base64 data at input byte <index in the input>`.
// base64.is_valid is whether that decode succeeds. base64url.encode is the URL alphabet
// with padding, encode_no_pad without; base64url.decode accepts either, padded first.
// hex.encode is lowercase; hex.decode takes either case and fails as Go does:
// `hex.decode: encoding/hex: invalid byte: U+0067 'g'`, or
// `hex.decode: encoding/hex: odd length hex string`.

import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

// The UTF-8 bytes of a well-formed string, as an array of numbers 0-255.
function utf8Bytes(text) {
  const bytes = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(
        0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f),
      );
    }
  }
  return bytes;
}

// One decoded code point at bytes[i] as [codePoint, width], Go's utf8.DecodeRune: an
// invalid or truncated encoding is [0xFFFD, 1], a genuine U+FFFD its own width.
function decodeRune(bytes, i) {
  const b0 = bytes[i];
  if (b0 < 0x80) return [b0, 1];
  const cont = (j) => j < bytes.length && bytes[j] >= 0x80 && bytes[j] <= 0xbf;
  if (b0 >= 0xc2 && b0 <= 0xdf && cont(i + 1)) {
    return [((b0 & 0x1f) << 6) | (bytes[i + 1] & 0x3f), 2];
  }
  if (b0 >= 0xe0 && b0 <= 0xef && cont(i + 1) && cont(i + 2)) {
    const b1 = bytes[i + 1];
    const ok = b0 === 0xe0 ? b1 >= 0xa0 : b0 === 0xed ? b1 <= 0x9f : true;
    if (ok) return [((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (bytes[i + 2] & 0x3f), 3];
  }
  if (b0 >= 0xf0 && b0 <= 0xf4 && cont(i + 1) && cont(i + 2) && cont(i + 3)) {
    const b1 = bytes[i + 1];
    const ok = b0 === 0xf0 ? b1 >= 0x90 : b0 === 0xf4 ? b1 <= 0x8f : true;
    if (ok) {
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12)
        | ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f);
      return [cp, 4];
    }
  }
  return [0xfffd, 1];
}

// Bytes as a string, Go's string(bytes) read by runes.
function stringOfBytes(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length;) {
    const [cp, width] = decodeRune(bytes, i);
    out += String.fromCodePoint(cp);
    i += width;
  }
  return out;
}

function encodeBase64(bytes, alphabet, pad) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += alphabet[a >> 2] + alphabet[((a & 3) << 4) | (b >> 4)];
    if (i + 1 < bytes.length) out += alphabet[((b & 15) << 2) | (c >> 6)];
    else if (pad) out += '=';
    if (i + 2 < bytes.length) out += alphabet[c & 63];
    else if (pad) out += '=';
  }
  return out;
}

// Go's base64 decode of `text` in `alphabet`, padding required or not. Returns the
// bytes, or the input byte index Go's CorruptInputError names.
function decodeBase64(text, alphabet, padded) {
  const values = new Map([...alphabet].map((ch, i) => [ch, i]));
  const bytes = [];
  let acc = 0;
  let accBits = 0;
  let seenPad = 0;
  let dataChars = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\r' || ch === '\n') continue;
    if (ch === '=') {
      if (!padded) return { errorAt: i };
      seenPad += 1;
      if (seenPad > 2) return { errorAt: i };
      continue;
    }
    if (seenPad > 0) return { errorAt: i };
    const value = values.get(ch);
    if (value === undefined) return { errorAt: i };
    dataChars += 1;
    acc = (acc << 6) | value;
    accBits += 6;
    if (accBits >= 8) {
      accBits -= 8;
      bytes.push((acc >> accBits) & 0xff);
    }
  }
  const total = dataChars + seenPad;
  if (padded) {
    if (total % 4 !== 0) return { errorAt: text.length - (total % 4) };
    if (seenPad === 1 && dataChars % 4 !== 3) return { errorAt: text.length - 1 };
    if (seenPad === 2 && dataChars % 4 !== 2) return { errorAt: text.length - 2 };
  } else if (dataChars % 4 === 1) {
    return { errorAt: text.length - 1 };
  }
  return { bytes };
}

function decodeOrThrow(name, text, alphabet, padded) {
  const result = decodeBase64(text, alphabet, padded);
  if (result.errorAt !== undefined) {
    throw builtinError(name, `illegal base64 data at input byte ${result.errorAt}`);
  }
  return stringOfBytes(result.bytes);
}

function stringOperand(name, value) {
  operandOf(name, 1, value, 'string');
  return value;
}

defineBuiltin('base64.encode', {
  fn: ([value]) => encodeBase64(utf8Bytes(stringOperand('base64.encode', value)), STD, true),
});
defineBuiltin('base64.decode', {
  fn: ([value]) => decodeOrThrow('base64.decode', stringOperand('base64.decode', value), STD, true),
});
defineBuiltin('base64.is_valid', {
  fn: ([value]) => decodeBase64(
    stringOperand('base64.is_valid', value), STD, true,
  ).errorAt === undefined,
});
defineBuiltin('base64url.encode', {
  fn: ([value]) => encodeBase64(utf8Bytes(stringOperand('base64url.encode', value)), URL, true),
});
defineBuiltin('base64url.encode_no_pad', {
  fn: ([value]) => encodeBase64(
    utf8Bytes(stringOperand('base64url.encode_no_pad', value)), URL, false,
  ),
});
defineBuiltin('base64url.decode', {
  fn: ([value]) => {
    const text = stringOperand('base64url.decode', value);
    const padded = decodeBase64(text, URL, true);
    if (padded.errorAt === undefined) return stringOfBytes(padded.bytes);
    return decodeOrThrow('base64url.decode', text, URL, false);
  },
});

const HEX = '0123456789abcdef';

defineBuiltin('hex.encode', {
  fn: ([value]) => utf8Bytes(stringOperand('hex.encode', value))
    .map((byte) => HEX[byte >> 4] + HEX[byte & 15]).join(''),
});
defineBuiltin('hex.decode', {
  fn: ([value]) => {
    const text = stringOperand('hex.decode', value);
    const bytes = [];
    for (let i = 0; i + 1 < text.length; i += 2) {
      const hi = HEX.indexOf(text[i].toLowerCase());
      const lo = HEX.indexOf(text[i + 1].toLowerCase());
      const bad = hi < 0 ? text[i] : lo < 0 ? text[i + 1] : null;
      if (bad !== null) {
        const cp = bad.codePointAt(0);
        const shown = cp >= 0x20 && cp !== 0x7f ? ` '${bad}'` : '';
        const hex = cp.toString(16).toUpperCase().padStart(4, '0');
        throw builtinError('hex.decode', `encoding/hex: invalid byte: U+${hex}${shown}`);
      }
      bytes.push((hi << 4) | lo);
    }
    if (text.length % 2 === 1) {
      throw builtinError('hex.decode', 'encoding/hex: odd length hex string');
    }
    return stringOfBytes(bytes);
  },
});

// base64UrlDecode(text): the bytes of the base64url `text`, padded or not, or null.
export function base64UrlDecode(text) {
  const padded = decodeBase64(text, URL, true);
  if (padded.errorAt === undefined) return padded.bytes;
  const raw = decodeBase64(text, URL, false);
  return raw.errorAt === undefined ? raw.bytes : null;
}
