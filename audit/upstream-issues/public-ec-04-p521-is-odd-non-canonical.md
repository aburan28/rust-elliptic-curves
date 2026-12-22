<!--
target repository: RustCrypto/elliptic-curves
channel: public issue: https://github.com/RustCrypto/elliptic-curves/issues/new
suggested severity: Low
audit finding ids: F-F7
-->
# p521: FieldElement::is_odd reads a non-canonical limb; sgn0 / map_to_curve wrong for u ≡ 0 (mod p)

**Affected:** `p521` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)), fiat-crypto backend.

`p521/src/arithmetic/field.rs` implements `is_odd` as `self.0[0] & 1` on the fiat tight representation, which may be a non-canonical representative. `-FieldElement::ZERO`, `ONE - ONE` and `a - a` give `is_odd() == true` while `is_zero() == true`. `sgn0` in `p521/src/arithmetic/hash2curve.rs` uses it, so `map_to_curve` returns the y-negation of the RFC 9380 result for `u = p` and `u = 2p` (3 of 318 test inputs; `u = 0` itself is correct). Hash output hitting `u ≡ 0` has probability ~2^-521, so this is a conformance bug rather than an exploitable one, but point compression uses the same function.

**Fix:** parity from the canonical encoding (`self.to_bytes()[65] & 1`, constant-time). Implemented with a test in https://github.com/aburan28/rust-elliptic-curves/pull/2 (commit 77f7f62).
