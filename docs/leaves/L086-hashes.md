# L086-hashes

`crypto.md5`, `crypto.sha1` and `crypto.sha256` in `src/builtins/hashes.js`, as OPA v1.23.0
answers: the digest of the string's UTF-8 bytes, as lowercase hex. MD5 (RFC 1321), SHA-1 and
SHA-256 (FIPS 180-4) are written in plain JavaScript. Exports `digest(algorithm, bytes)`
returning a Uint8Array, for L087-hmac.
