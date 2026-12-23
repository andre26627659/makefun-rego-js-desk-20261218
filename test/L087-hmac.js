// L087-hmac: crypto.hmac.md5, .sha1, .sha256, .sha512, crypto.hmac.equal. Expected outcomes are OPA v1.23.0's,
// cross-checked against RFC 4231-style vectors for keys at and past each digest's block size.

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

test('each algorithm MACs the message under the key, message first', () => {
  assert.equal(value('crypto.hmac.md5("foo", "bar")'), '31b6db9e5eb4addb42f1a6ca07367adc');
  assert.equal(value('crypto.hmac.sha1("foo", "bar")'), '85d155c55ed286a300bd1cf124de08d87e914f3a');
  assert.equal(
    value('crypto.hmac.sha256("foo", "bar")'),
    '147933218aaabc0b8b10a2b3a5c34684c8d94341bcf10a4736dc7270f7741851',
  );
  assert.equal(
    value('crypto.hmac.sha512("foo", "bar")'),
    '24257d7210582a65c731ec55159c8184cc24c02489453e58587f71f44c23a2d61b4b72154a89d17b2d49448a8452ea066f4fc56a2bcead45c088572ffccdb3d8',
  );
  assert.equal(value('crypto.hmac.sha256("", "")'), 'b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad');
});

test('message and key are read as UTF-8', () => {
  assert.equal(value('crypto.hmac.md5("åäöçß🥲♙Ω", "秘密の")'), '20a8743c2157ac60b7e8b79c83651b8d');
  assert.equal(
    value('crypto.hmac.sha512("åäöçß🥲♙Ω", "秘密の")'),
    '192f5afded233d6e21427aa26ed267ac118cfa2971013d91cbed530c0b208d78138b83dfe1d6cc3553d7bd518f22a481402c723028e1279d1ffbe8f11ea6b125',
  );
});

test('a key past the block size is hashed first, at 64 and at 128 bytes', () => {
  const keyOf = (n) => 'k'.repeat(n);
  assert.equal(
    value(`crypto.hmac.sha256("msg", "${keyOf(64)}")`),
    'd62ad25bb128e96ab6ef43464aaf2bb91b5b85f013381e9ba6be747e8d0911b2',
  );
  assert.equal(
    value(`crypto.hmac.sha256("msg", "${keyOf(65)}")`),
    'c65585780e821bd312cfaa440c33cb28d6af6b323d4977ae83934834ce589e38',
  );
  assert.equal(
    value(`crypto.hmac.sha256("msg", "${keyOf(200)}")`),
    'e2adadca233bc31c6e6126c865132c3e945f9dedd44797a1e5acc3c037bc21fc',
  );
  assert.equal(
    value(`crypto.hmac.sha512("msg", "${keyOf(128)}")`),
    'ba15c246e6ec29c3d566b5d50b49d453cbb6dbd11daa364a042658cf6794a431ab9b4ac2d16ee1cea951caa3a1645588b4f6c26f69ef80105138f3ba374bec9d',
  );
  assert.equal(
    value(`crypto.hmac.sha512("msg", "${keyOf(129)}")`),
    '3dae3aa197b6e3e823c526c2d19edf22497995f4c1665982537854f02f50d213eb55460fc3578867bb2360e9a0304fe978d9afcd7359b16389ea431f1e8bb7f7',
  );
});

test('crypto.hmac.equal compares the decoded bytes, either hex case', () => {
  assert.equal(value('crypto.hmac.equal("31b6db9e", "31B6DB9E")'), true);
  assert.equal(value('crypto.hmac.equal("", "")'), true);
  assert.equal(value('crypto.hmac.equal("31b6", "31b6db")'), false);
  assert.equal(value('crypto.hmac.equal("31b6", "31b7")'), false);
});

test('crypto.hmac.equal refuses bad hex in Go encoding/hex words', () => {
  assert.match(thrown('crypto.hmac.equal("zz", "00")'), /encoding\/hex: invalid byte: U\+007A 'z'/);
  assert.match(thrown('crypto.hmac.equal("0", "00")'), /encoding\/hex: odd length hex string/);
  assert.match(thrown('crypto.hmac.equal("00", "0g")'), /encoding\/hex: invalid byte: U\+0067 'g'/);
});

test('non-string operands are refused as invalid arguments', () => {
  assert.match(thrown('crypto.hmac.sha256(1, "k")'), /crypto\.hmac\.sha256: invalid argument\(s\)/);
  assert.match(thrown('crypto.hmac.sha256("m", 2)'), /crypto\.hmac\.sha256: invalid argument\(s\)/);
  assert.match(thrown('crypto.hmac.equal("00", true)'), /crypto\.hmac\.equal: invalid argument\(s\)/);
});
