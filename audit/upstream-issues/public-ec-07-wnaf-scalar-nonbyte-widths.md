<!--
target repository: RustCrypto/elliptic-curves
channel: public issue: https://github.com/RustCrypto/elliptic-curves/issues/new
suggested severity: Low
audit finding ids: F-F8 (wnaf)
-->
# wnaf: WnafScalar::from_le_bytes silently wrong when NUM_BITS is not a multiple of 8 and high bits are set

**Affected:** `wnaf` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

`WnafScalar::from_le_bytes` assumes the input fits in `NUM_BITS`. The recoding itself is correct under that precondition (3,622,451 random cases over windows 2-8 and bit lengths 1-528, with and without debug assertions, 0 failures). When `NUM_BITS` is not a multiple of 8 (255, 446, 521) and the caller passes bytes with bits at or above `NUM_BITS` set, the decomposition is silently wrong rather than rejected; a `[u8; N]` input cannot express that precondition in the type. The in-tree implementors are 256- and 384-bit, so no shipped curve hits it today, but third-party implementors at those widths would. Suggest masking the top byte to `NUM_BITS % 8` bits (or returning an error), with a test at `NUM_BITS` of 255 and 521. Not changed in the fork.
