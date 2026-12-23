# L089-jwt-hs: io.jwt.verify_hs256, .verify_hs384, .verify_hs512

Each `io.jwt.verify_hs<bits>(token, secret)` answers whether the token's third section is the HMAC of its
first two sections exactly as written, dot included, under the secret's bytes. A token that does not split
into three dot-separated sections fails with `encoded JWT must have 3 sections, found N`. The signature is
read as unpadded base64url, as Go's `RawURLEncoding` reads it: padding, a character outside the alphabet, or
a length that makes no whole bytes means the signature does not decode, and the answer is `false` rather
than an error. The header's `alg` is never read; each builtin checks its own algorithm. HS256 and HS512
build on L087's `hmac`; HS384's SHA-384 is computed in `src/builtins/jwt-hs/sha384.js`, its round constants
derived from the cube roots of the first eighty primes instead of tabulated.

Tests: `node --test test/L089-jwt-hs.js`. Their expected outcomes were taken from OPA v1.23.0.

## Notice: Open Policy Agent

The behaviour and the messages follow OPA v1.23.0 (Copyright The OPA Authors, Apache License, Version 2.0, whose text is in
NOTICE.md).
