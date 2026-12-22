<!--
target repository: RustCrypto/elliptic-curves
channel: public issue: https://github.com/RustCrypto/elliptic-curves/issues/new
suggested severity: Low
audit finding ids: F-F8 (hash2curve)
-->
# hash2curve: hash_to_scalar lets the caller pick L, allowing biased scalars

**Affected:** `hash2curve` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

`hash_to_scalar::<C, X, L>` compiles for any `L` (e.g. `hash_to_scalar::<NistP256, _, U32>`), so a caller can derive a 256-bit scalar from 32 bytes and reduce modulo a 256-bit order, which is biased. RFC 9380 fixes `L = ceil((ceil(log2(p)) + k) / 8)`. Consider tying `L` to the curve (`C::HashToScalarL`) or asserting `L >= FieldBytesSize + k/8` at compile time. Not changed in the fork.
