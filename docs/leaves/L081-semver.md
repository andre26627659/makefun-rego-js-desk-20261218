# L081-semver

`semver.is_valid(x)` and `semver.compare(a, b)` in `src/builtins/semver.js`, as OPA v1.23.0's
internal/semver behaves: MAJOR.MINOR.PATCH with optional pre-release and build sections, one
leading lowercase `v` allowed, no leading zeros in the core numbers or numeric pre-release
identifiers, no empty section or identifier, core numbers within int64. `is_valid` answers
false for a non-string. `compare` follows SemVer precedence and ignores build metadata; an
invalid version is `eval_builtin_error`
`semver.compare: operand <pos>: string "<s>" is not a valid SemVer`.
