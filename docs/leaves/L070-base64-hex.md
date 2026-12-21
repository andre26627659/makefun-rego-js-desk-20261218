# L070-base64-hex

The base64, base64url and hex builtins in `src/builtins/base64-hex.js`, as OPA v1.23.0 over
Go's encoding/base64 and encoding/hex behaves. Strings convert through their UTF-8 bytes;
decoded bytes read back with each invalid UTF-8 byte as U+FFFD. `base64.decode` requires
padding and ignores CR/LF, failing with `illegal base64 data at input byte <index>`;
`base64.is_valid` is whether that decode succeeds. `base64url.decode` accepts padded or raw
input. `hex.decode` fails with Go's `encoding/hex: invalid byte: U+0067 'g'` or
`encoding/hex: odd length hex string`. Exports `base64UrlDecode(text)` for L088-jwt-decode.
