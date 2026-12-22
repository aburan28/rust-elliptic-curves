<!--
target repository: RustCrypto/elliptic-curves
channel: public issue: https://github.com/RustCrypto/elliptic-curves/issues/new
suggested severity: Medium (misuse-prone API)
audit finding ids: F-F2, F-F8 (from_scalars)
-->
# bignp256: hash_secret_to_curve silently truncates input to 32 bytes; Signature::from_scalars drops the upper 16 bytes of s0

**Affected:** `bignp256` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

1. `bignp256/src/swu.rs` `hash_secret_to_curve` accepts any `&[u8]`, ignores bytes after the 32nd and zero-pads shorter inputs:
```
H(x32) == H(x32 || "different suffix")
H("abc") == H("abc\0\0")
H("")   == H([0; 32])
```
A PAKE-style secret-to-point map therefore loses suffix/session binding. Fix: take `&[u8; 32]`, or return an error for any other length.

2. `bignp256/src/ecdsa.rs` `Signature::from_scalars` (~line 103, by code reading) copies only the low 16 bytes of `s0` into the 48-byte signature; a caller passing a full-width scalar gets a silently different signature. Fix: reject `s0 >= 2^128` or take a `[u8; 16]`.
