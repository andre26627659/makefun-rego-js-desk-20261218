# L087-hmac: crypto.hmac.md5, .sha1, .sha256, .sha512, crypto.hmac.equal

Each `crypto.hmac.<algorithm>(message, key)` answers the HMAC of the message's bytes under the key's bytes in
lowercase hex, message first as OPA orders them. A key longer than the digest's block (64 bytes, 128 for
SHA-512) is hashed before padding. `crypto.hmac.equal` hex-decodes both operands as Go's `encoding/hex` does —
either case, its invalid-byte and odd-length errors included — and compares the decoded bytes.

Tests: `node --test test/L087-hmac.js`. Their expected outcomes were taken from OPA v1.23.0.

## Notice: Open Policy Agent

The behaviour and the messages follow OPA v1.23.0 (Copyright The OPA Authors, Apache License, Version 2.0, whose text is in
NOTICE.md).
