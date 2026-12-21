// L081-semver: semver.is_valid, semver.compare, as OPA v1.23.0 answers.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const value = (query) =>
  JSON.parse(rego({ query: `x := ${query}` })).map((row) => row.bindings.x);

test('semver.is_valid', () => {
  assert.deepEqual(value('semver.is_valid("1.0.0")'), [true]);
  assert.deepEqual(value('semver.is_valid("v1.1.12-rc1+foo")'), [true]);
  assert.deepEqual(value('semver.is_valid("1")'), [false]);
  assert.deepEqual(value('semver.is_valid(1)'), [false]);
  assert.deepEqual(value('semver.is_valid("01.2.3")'), [false]);
  assert.deepEqual(value('semver.is_valid("1.2.3-01")'), [false]);
  assert.deepEqual(value('semver.is_valid("1.2.3-")'), [false]);
  assert.deepEqual(value('semver.is_valid("1.2.3+")'), [false]);
  assert.deepEqual(value('semver.is_valid("1.2.3+01")'), [true]);
});

test('semver.compare', () => {
  assert.deepEqual(value('semver.compare("1.0.0", "2.0.0")'), [-1]);
  assert.deepEqual(value('semver.compare("2.0.0", "1.0.0")'), [1]);
  assert.deepEqual(value('semver.compare("1.2.3+01", "1.2.3+2")'), [0]);
  assert.deepEqual(value('semver.compare("1.0.0-alpha", "1.0.0")'), [-1]);
  assert.deepEqual(value('semver.compare("1.0.0-alpha", "1.0.0-alpha.1")'), [-1]);
  assert.deepEqual(value('semver.compare("1.0.0-1", "1.0.0-alpha")'), [-1]);
  assert.deepEqual(value('semver.compare("1", "1.0.0")'), []);
  assert.throws(
    () => rego({ query: 'x := semver.compare("1", "1.0.0")', strict: true }),
    (err) => err.code === 'eval_builtin_error'
      && err.message === 'semver.compare: operand 1: string "1" is not a valid SemVer',
  );
});
