// L086-hashes: crypto.md5, crypto.sha1, crypto.sha256, as OPA v1.23.0 answers.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const value = (query) =>
  JSON.parse(rego({ query: `x := ${query}` })).map((row) => row.bindings.x);

test('digests of a string', () => {
  assert.deepEqual(value('crypto.md5("lorem ipsum")'), ['80a751fde577028640c419000e33eba6']);
  assert.deepEqual(value('crypto.sha1("lorem ipsum")'), ['bfb7759a67daeb65410490b4d98bb9da7d1ea2ce']);
  assert.deepEqual(
    value('crypto.sha256("lorem ipsum")'),
    ['5e2bf57d3f40c4b6df69daf1936cb766f832374b4fc0259a7cbff06e2f70f269'],
  );
  assert.deepEqual(value('crypto.md5("")'), ['d41d8cd98f00b204e9800998ecf8427e']);
  assert.deepEqual(value('crypto.sha256("abc")'), [
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  ]);
  assert.throws(() => value('crypto.md5(1)'), (err) => err.code === 'rego_type_error');
});
