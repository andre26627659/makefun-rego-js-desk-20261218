# makefun-rego-js-desk-20261218

Working record for the make.fun desk bounty "Rego in JavaScript desk round:
Friday 18 December 2026" (campaign `spec-rego`, reimplementing OPA v1.23.0's
Rego in plain JavaScript). The official entry is the desk submission to
make.fun; credited leaves land in the campaign repository under the linked
GitHub account. This repository holds the curated build work.

## Prepared wave-4 leaves

Wave 4 hidden cases were not yet posted when these were prepared; each leaf
is submitted to the desk, one per submission, once its wave posts.

| Leaf | Weight | Files | Public examples |
| --- | --- | --- | --- |
| L070-base64-hex | 3 | `src/builtins/base64-hex.js` | 19/19 match |
| L081-semver | 2 | `src/builtins/semver.js` | 24/24 match |
| L086-hashes | 3 | `src/builtins/hashes.js` | 3/3 match, digest cross-checked |
| L087-hmac | 3 | `src/builtins/hmac.js` | 13/13 match, key-length boundaries cross-checked |

Status 2026-12-23: L070 and L086 desk submissions were rejected without credit
(test_failed and a duplication policy gate respectively); L070, L081 and L086
have since landed on the campaign head from other submissions. L087-hmac is
built on campaign head `a60c77d` and ready to submit; the account's desk check
allowance was exhausted until 2026-12-24T21:31:28Z, so it had not been sent yet.

Each leaf also has its test under `test/` and notes under `docs/leaves/`.
Integration was verified by overlaying the leaves on the campaign head and
running its case runner: only the prepared leaves' example records changed,
with no regressions elsewhere.

No credentials, keys, or kit files are stored here.
