<!--
target repository: RustCrypto/elliptic-curves
channel: public issue: https://github.com/RustCrypto/elliptic-curves/issues/new
suggested severity: Low
audit finding ids: D-F7, D-F10
-->
# ed448-goldilocks / x448 hardening: SecretKey<Ed448> panics, to_edwards is todo!(), prehash bound ineffective, EphemeralSecret is Clone and reusable, Decaf448 endianness default

**Affected:** `ed448-goldilocks` 0.14.0-pre.15, `x448` 0.14.0-pre.12 (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

- `elliptic_curve::SecretKey<Ed448>::generate()` and `from_bytes` panic with "U448 is too small to store requested 456 bits" (57-byte `FieldBytesSize` vs `U448`).
- `MontgomeryPoint::to_edwards` is a public `todo!()`: any call aborts the process.
- `PreHasherXmd<Sha256>` panics; the prehash size bound (`IsEqual<U64>`) compiles for any size, and `sign_prehash` accepts any length.
- `x448::EphemeralSecret` is `Clone` and `diffie_hellman` takes `&self`, so it is reusable despite the type's name and docs.
- `Decaf448` does not set `FIELD_ENDIANNESS`; the default is big-endian while its scalars are little-endian, so loading the little-endian encoding of `5` through the generic path yields a different scalar.
- Incomplete zeroization of signing locals (`sign/expanded.rs:48-50`, `:124-126`).
- `VerifyingKey::default()` inherits the all-zero `CompressedEdwardsY::IDENTITY`, which encodes an order-4 point rather than the identity (fixed in the fork).
- `EdwardsPoint::scalar_mul` drops torsion (`(G+T)*1 == G`), which contradicts `PrimeGroup` for points admitted by `from_coordinates` (see the separate point-validation report).

Fixes are straightforward API hardening: return errors instead of panicking, remove or implement `to_edwards`, make `EphemeralSecret` consume `self`, set `FIELD_ENDIANNESS` for `Decaf448`. Not changed in the fork.
