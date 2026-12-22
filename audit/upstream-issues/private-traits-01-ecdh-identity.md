<!--
target repository: RustCrypto/traits
channel: PRIVATE security advisory: https://github.com/RustCrypto/traits/security/advisories/new
suggested severity: Low-Medium
audit finding ids: A-F3, A-F5
-->
# elliptic-curve: ecdh::diffie_hellman accepts the identity AffinePoint and returns an all-zero secret; NonIdentity::from_bytes_unchecked is a safe fn that yields an identity PublicKey

**Affected:** `elliptic-curve` 0.14.3, `src/ecdh.rs` (`diffie_hellman`), `src/point/non_identity.rs`, `src/public_key.rs`.

1. `ecdh::diffie_hellman(secret, public: impl Borrow<AffinePoint<C>>)` performs no identity check and `SharedSecret::new` takes `point.x()`:
```
p256 / bp256r1 / sm2 / p521:  ECDH(k, IDENTITY) = 0000...00
```
`AffinePoint::from_sec1_point` and serde for `AffinePoint` accept `00` as the identity, so a caller that parses a peer key as `AffinePoint` instead of `PublicKey` can be forced to a known shared secret. (`EphemeralSecret::diffie_hellman` and `SecretKey::diffie_hellman` take `&PublicKey` and are safe; off-curve points cannot reach the function through safe API.)

2. `NonIdentity::<AffinePoint>::from_bytes_unchecked(&[0; 33])` returns the identity wrapped in `NonIdentity`, and `From<&NonIdentity<P>> for PublicKey` carries it into a `PublicKey` whose invariant is "not the identity". `primeorder` implements "unchecked" as fully checked, so the only thing skipped is the `NonIdentity` invariant itself.

**Fix:** take `NonIdentity<AffinePoint>` / `&PublicKey` in `diffie_hellman` (or check `is_identity` and return an error), and keep the identity check in `NonIdentity::from_bytes_unchecked`.
