<!--
target repository: RustCrypto/signatures
channel: public issue: https://github.com/RustCrypto/signatures/issues/new
suggested severity: Medium (DoS)
audit finding ids: F-F1
-->
# ecdsa: Signature::from_str panics on non-ASCII input

**Affected:** `ecdsa` 0.17.x, `src/lib.rs` (`impl FromStr for Signature`, ~lines 398-412), all curves.

`hex.len()` counts bytes, then `str::split_at(len / 2)` can land inside a multi-byte UTF-8 character:
```
"0"*63 + "é" + "0"*63  parsed as a P-256 signature
-> panic: byte index 64 is not a char boundary
```
Any service parsing untrusted hex signatures with `FromStr` can be crashed. A 2M-input parser fuzz run found no other panic.

**Fix:** `str::split_at_checked`, or reject non-ASCII input up front.
