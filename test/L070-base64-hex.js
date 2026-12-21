// L070-base64-hex: base64, base64url and hex builtins, as OPA v1.23.0 answers.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const value = (query) =>
  JSON.parse(rego({ query: `x := ${query}` })).map((row) => row.bindings.x);

test('base64 and base64url', () => {
  assert.deepEqual(value('base64.encode("hello")'), ['aGVsbG8=']);
  assert.deepEqual(value('base64.encode("subjects?_d")'), ['c3ViamVjdHM/X2Q=']);
  assert.deepEqual(value('base64.decode("aGVsbG8=")'), ['hello']);
  assert.deepEqual(value('base64.is_valid("aGVsbG8=")'), [true]);
  assert.deepEqual(value('base64.is_valid("abc")'), [false]);
  assert.deepEqual(value('base64url.encode("hello")'), ['aGVsbG8=']);
  assert.deepEqual(value('base64url.encode_no_pad("hello")'), ['aGVsbG8']);
  assert.deepEqual(value('base64url.decode("aGVsbG8=")'), ['hello']);
  assert.deepEqual(value('base64url.decode("aGVsbG8")'), ['hello']);
  assert.deepEqual(value('count(base64.decode("2E84ZuPUd7zfvCZSNEchVpDEIj6PL7JfLpIqyxVG16k="))'), [30]);
});

test('hex', () => {
  assert.deepEqual(value('hex.encode("lorem ipsum")'), ['6c6f72656d20697073756d']);
  assert.deepEqual(value('hex.decode("6c6f72656d20697073756d")'), ['lorem ipsum']);
  assert.deepEqual(value('hex.decode("fghijkl")'), []);
  assert.throws(
    () => rego({ query: 'x := hex.decode("fghijkl")', strict: true }),
    (err) => err.code === 'eval_builtin_error'
      && err.message === "hex.decode: encoding/hex: invalid byte: U+0067 'g'",
  );
});
