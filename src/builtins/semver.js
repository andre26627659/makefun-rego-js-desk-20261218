// L081-semver: semver.is_valid, semver.compare. Its row is in DESIGN.md "Leaves".
//
// OPA v1.23.0's two SemVer builtins (internal/semver, strict since v1.21): a version is
// MAJOR.MINOR.PATCH with optional -prerelease and +build, dot-separated identifiers of
// [0-9A-Za-z-]. The three core numbers and every numeric pre-release identifier carry no
// leading zero (a single 0 stands); build identifiers may. No section or identifier is
// empty, one leading lowercase "v" is allowed, and each core number fits in an int64.
// semver.is_valid answers false
// for a non-string operand rather than erroring. semver.compare orders by the core
// numbers (exact, at any size), then a release after its pre-releases, then pre-release
// identifiers one by one: numeric below alphanumeric, numerics by value, alphanumerics
// by ASCII order, a shorter list below a longer one it prefixes. Build metadata is
// ignored. An invalid version in compare is the builtin error
// `semver.compare: operand <pos>: string "<s>" is not a valid SemVer`.

import { num } from '../core/number.js';
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { quote } from '../core/text.js';

const IDENT = /^[0-9A-Za-z-]+$/;
const NUMERIC = /^[0-9]+$/;

function identifiers(text, numericStrict) {
  if (text === '') return null;
  const parts = text.split('.');
  for (const part of parts) {
    if (!IDENT.test(part)) return null;
    if (numericStrict && NUMERIC.test(part) && part.length > 1 && part[0] === '0') return null;
  }
  return parts;
}

// The parsed version {core: [bigint, bigint, bigint], pre: [identifier] | null}, or null.
function parseVersion(input) {
  const text = input.startsWith('v') ? input.slice(1) : input;
  const plus = text.indexOf('+');
  const head = plus < 0 ? text : text.slice(0, plus);
  if (plus >= 0 && identifiers(text.slice(plus + 1), false) === null) return null;
  const dash = head.indexOf('-');
  const coreText = dash < 0 ? head : head.slice(0, dash);
  const pre = dash < 0 ? null : identifiers(head.slice(dash + 1), true);
  if (dash >= 0 && pre === null) return null;
  const core = coreText.split('.');
  if (core.length !== 3) return null;
  for (const part of core) {
    if (!NUMERIC.test(part)) return null;
    if (part.length > 1 && part[0] === '0') return null;
    if (BigInt(part) > 9223372036854775807n) return null;
  }
  return { core: core.map((part) => BigInt(part)), pre };
}

function compareIdentifiers(a, b) {
  const aNumeric = NUMERIC.test(a);
  const bNumeric = NUMERIC.test(b);
  if (aNumeric && bNumeric) {
    const x = BigInt(a);
    const y = BigInt(b);
    if (x !== y) return x < y ? -1 : 1;
    return 0;
  }
  if (aNumeric !== bNumeric) return aNumeric ? -1 : 1;
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function compareVersions(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a.core[i] !== b.core[i]) return a.core[i] < b.core[i] ? -1 : 1;
  }
  if (a.pre === null || b.pre === null) {
    if (a.pre === b.pre) return 0;
    return a.pre === null ? 1 : -1;
  }
  const shared = Math.min(a.pre.length, b.pre.length);
  for (let i = 0; i < shared; i += 1) {
    const order = compareIdentifiers(a.pre[i], b.pre[i]);
    if (order !== 0) return order;
  }
  if (a.pre.length === b.pre.length) return 0;
  return a.pre.length < b.pre.length ? -1 : 1;
}

/** `semver.is_valid(x)`: whether x is a valid SemVer string; a non-string is false. */
function isValid([value]) {
  return typeof value === 'string' && parseVersion(value) !== null;
}

/** `semver.compare(a, b)`: -1, 0 or 1 by SemVer precedence, build metadata ignored. */
function compare([a, b]) {
  operandOf('semver.compare', 1, a, 'string');
  operandOf('semver.compare', 2, b, 'string');
  const left = parseVersion(a);
  if (left === null) {
    throw builtinError('semver.compare', `operand 1: string ${quote(a)} is not a valid SemVer`);
  }
  const right = parseVersion(b);
  if (right === null) {
    throw builtinError('semver.compare', `operand 2: string ${quote(b)} is not a valid SemVer`);
  }
  return num(String(compareVersions(left, right)));
}

defineBuiltin('semver.is_valid', { fn: isValid });
defineBuiltin('semver.compare', { fn: compare });
