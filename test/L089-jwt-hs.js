// L089-jwt-hs: io.jwt.verify_hs256, .verify_hs384, .verify_hs512. Expected outcomes are OPA v1.23.0's; the
// tokens below were signed independently (HMAC over the first two sections, unpadded base64url signature).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const value = (expr, strict = true) => {
  const rows = JSON.parse(rego({ query: `x := ${expr}`, strict }));
  return rows.length === 0 ? undefined : rows[0].bindings.x;
};

const thrown = (expr) => {
  try {
    value(expr);
  } catch (err) {
    return `${err.code}: ${err.message}`;
  }
  return null;
};

const HEAD = 'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFuZHJlIiwiYWRtaW4iOnRydWV9';
const TOKENS = {
  256: `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${HEAD}.rdPBJ1olvXy2_69mBdvHTWiImjW7Z5MJ7jCizWQ3gts`,
  384: `eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9.${HEAD}.M001kZuU0ciTsJ9-J9R46OJmXVj5J8qEw6A2f_1cYq4bKC0hXPY99zn9-fGLc_6L`,
  512: `eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9.${HEAD}.ekX8F0-kkLtUIFb_V2juHQoDpNu9e9zABttSfyhQkI1a5ZU8uszGTk1ZCr-sg-euY79ivkILjfCJ5fWiNxdHew`,
};

test('a correctly signed token verifies under its own algorithm', () => {
  for (const bits of [256, 384, 512]) {
    assert.equal(value(`io.jwt.verify_hs${bits}("${TOKENS[bits]}", "s3cr3t")`), true);
  }
});

test('a wrong secret, a tampered payload, or the wrong algorithm does not verify', () => {
  for (const bits of [256, 384, 512]) {
    assert.equal(value(`io.jwt.verify_hs${bits}("${TOKENS[bits]}", "wrong")`), false);
    assert.equal(value(`io.jwt.verify_hs${bits}("${TOKENS[bits].replace('IkFuZHJl', 'IkV2aWwi')}", "s3cr3t")`), false);
  }
  assert.equal(value(`io.jwt.verify_hs256("${TOKENS[384]}", "s3cr3t")`), false);
  assert.equal(value(`io.jwt.verify_hs512("${TOKENS[256]}", "s3cr3t")`), false);
});

test('an empty secret and a secret past the block size both MAC as OPA does', () => {
  const emptyKey = `eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9.${HEAD}.wU3wf2iYK0--XqSod8jE_dcjrWWcYqYvr62m2l6--JZMYwYyOIioMt7kmngbV-mK`;
  assert.equal(value(`io.jwt.verify_hs384("${emptyKey}", "")`), true);
  const long256 = `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${HEAD}.u6lBTK5wbCx-Ua5y09JQXUH-N6q3ttVZUwjioLPOARY`;
  assert.equal(value(`io.jwt.verify_hs256("${long256}", "${'k'.repeat(100)}")`), true);
  const long384 = `eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9.${HEAD}.xM2bSSrdn3dzB1TPXDK7PzNDZaZDI2weOgdcuKihYnRu_gR52F2fFyG4MEfImqkv`;
  assert.equal(value(`io.jwt.verify_hs384("${long384}", "${'k'.repeat(200)}")`), true);
});

test('a signature that is not unpadded base64url is false, not an error', () => {
  assert.equal(value(`io.jwt.verify_hs256("${TOKENS[256]}=", "s3cr3t")`), false);
  assert.equal(value(`io.jwt.verify_hs256("${TOKENS[256].slice(0, -1)}!", "s3cr3t")`), false);
  assert.equal(value(`io.jwt.verify_hs256("a.b.", "s3cr3t")`), false);
  assert.equal(value(`io.jwt.verify_hs256("a.b.c", "s3cr3t")`), false);
});

test('a token without three sections fails in OPA words', () => {
  assert.match(
    thrown('io.jwt.verify_hs256("only.two", "s3cr3t")'),
    /eval_builtin_error: io\.jwt\.verify_hs256: encoded JWT must have 3 sections, found 2/,
  );
  assert.match(thrown('io.jwt.verify_hs384("a.b.c.d", "s3cr3t")'), /found 4/);
  assert.match(thrown('io.jwt.verify_hs512("", "s3cr3t")'), /found 1/);
});

test('non-string operands are refused', () => {
  assert.match(thrown('io.jwt.verify_hs256(1, "s3cr3t")'), /io\.jwt\.verify_hs256: invalid argument\(s\)/);
  assert.match(thrown(`io.jwt.verify_hs384("${TOKENS[384]}", 2)`), /io\.jwt\.verify_hs384: invalid argument\(s\)/);
});
