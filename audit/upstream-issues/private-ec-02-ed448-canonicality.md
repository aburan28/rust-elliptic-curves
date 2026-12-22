<!--
target repository: RustCrypto/elliptic-curves
channel: PRIVATE security advisory: https://github.com/RustCrypto/elliptic-curves/security/advisories/new
suggested severity: Medium
audit finding ids: D-F4, D-F5, D-F6, D-F8, D-F10 (IDENTITY)
-->
# ed448-goldilocks: non-canonical scalar and point encodings accepted; Reduce impls wrong; into_subgroup returns 4P

**Affected:** `ed448-goldilocks` 0.14.0-pre.15 (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

### a. Scalar range check uses OR where AND is required
`edwards/scalar.rs`, `from_canonical_bytes`:
```rust
let is_valid = bytes[56].ct_eq(&0) | (bytes[55] >> 6).ct_eq(&0);
```
Every scalar below `l` already satisfies the second term, so byte 56 is never checked: 256 accepted encodings per scalar via `from_repr` / `TryFrom<&[u8]>`. The built-in Ed448 verifier has a separate, correct check, so signatures are unaffected; generic consumers of `PrimeField::from_repr` are.

### b. `Reduce` / `ReduceNonZero` implementations (`field/scalar.rs`)
- `Reduce<U448>` and `From<U448>` subtract `l` once, but the input may be up to ~`4l`: `reduce(2^448 - 1)` is non-canonical, `From(2l).is_zero() == false`.
- `Reduce<U896>` ends in `.split().1`, which is the **high** half: `reduce(U896::from(5)) == 0`, `reduce(U896::MAX) == 2^448 - 1`. `ReduceNonZero<U896>` likewise (`5 -> 1`).
- `Reduce<ScalarBytes<Ed448>>` always panics (57 bytes into `U448::from_le_slice`).
Catastrophic if any caller derives nonces through them (`hash_to_scalar`, `Reduce`-based wide reduction). The internal signer uses its own correct wide reduction.

### c. Non-canonical point decoding (`edwards/affine.rs`, `decompress_unchecked`)
Accepts `y >= p` (e.g. `p + 19`), non-zero bits in the 7 padding bits of byte 56 (128 variants per point), and `x = 0` with the sign bit set. RFC 8032 §5.2.3 requires all three to fail. `VerifyingKey` equality and hashing compare bytes, so one key has >= 128 encodings (blocklist / dedup bypass, consensus divergence). Third parties cannot use it for signature malleability because the hash covers the raw bytes.

### d. `CofactorGroup::into_subgroup` returns `clear_cofactor()` (= `4P`) instead of `self`
`edwards/extended.rs`. The trait contract is "returns `self` if it is contained in the prime-order subgroup". `G.into_subgroup() == G` is false, `== 4G` true.

### e. `CompressedEdwardsY::IDENTITY` is all zeros
That encodes `y = 0`, i.e. an order-4 point that fails `decompress()`; the identity is `(0, 1)`.

**Fixes:** `&` instead of `|`; full reductions via `rem_vartime` / `rem_wide_vartime` and the wide byte path; canonical checks (`FieldElement::from_repr(y).is_some()`, `(sign & 0x7f) == 0`, `!(x.is_zero() & sign_bit)`); `CtOption::new(self, self.is_torsion_free())`; `IDENTITY` with `bytes[0] = 1`. All implemented with tests in https://github.com/aburan28/rust-elliptic-curves/pull/2 (commit 77f7f62).
