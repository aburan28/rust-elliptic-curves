<!--
target repository: RustCrypto/elliptic-curves
channel: public issue: https://github.com/RustCrypto/elliptic-curves/issues/new
suggested severity: Medium (silent corruption)
audit finding ids: A-F1
-->
# bignp256: compressed SEC1 points decode to -P about half the time (parity bit taken from the wrong end of a little-endian y)

**Affected:** `primeorder` + `bignp256` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)); root cause shared with `sec1` 0.8.1.

`primeorder::AffinePoint::to_sec1_point(compress = true)` passes `self.y.to_repr()` to `sec1::EncodedPoint::from_affine_coordinates`, and `sec1` derives the `0x02`/`0x03` tag from `y.last() & 1`. That byte is the least significant one only for big-endian field encodings. `bignp256` sets `FIELD_ENDIANNESS = LittleEndian`, so the tag encodes bit 248 of `y`; the decoder (`primeorder/src/affine.rs`, `beta.is_odd().ct_eq(&y_is_odd)`) correctly uses numeric parity. The two are independent, so half of all points round-trip to `-P` silently, through `GroupEncoding`, serde, `to_sec1_point(true)` and `VerifyingKey`:

```
bignp256, 1000 random points decoded to -P: sec1-compressed 478, GroupEncoding 478, serde 478, PublicKey 478
VerifyingKey -> to_sec1_point(true) -> PublicKey::from_sec1_point: signature verifies 102, REJECTED (key negated) 98
all ten big-endian curves: 0 flips
```

Bign's default encoding is uncompressed, which bounds the impact; any protocol transporting compressed bign points (commitments, DKG shares, PAKE) gets sign-flipped values, and the output does not interoperate with a correct implementation.

**Fix:** derive the tag from `self.y.is_odd()` in `to_sec1_point` (the uncompressed path is unchanged), and add a compressed round-trip test to `test_projective_arithmetic!` so every curve runs it. Implemented in https://github.com/aburan28/rust-elliptic-curves/pull/2 (commit 77f7f62). `sec1::EncodedPoint::compress()` has the same flaw for already-encoded little-endian points (reported separately to RustCrypto/formats).
