<!--
target repository: RustCrypto/elliptic-curves
channel: PRIVATE security advisory: https://github.com/RustCrypto/elliptic-curves/security/advisories/new
suggested severity: High if logged / Low
audit finding ids: E-1, E-5, E-6
-->
# sm2: DecryptingKey Debug prints the private scalar; d = n-1 accepted and makes sign() panic; no zeroization

**Affected:** `sm2` 0.14.0 (released) and `master` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

### 1. `DecryptingKey` Debug leaks the private key
`sm2/src/pke/decrypting.rs`:
```rust
f.debug_struct("DecryptingKey").field("private_key", &self.secret_scalar.as_ref()) ...
```
Output: `DecryptingKey { private_key: Scalar(0x...0123456789ABCDEF), ... }`. Any `{:?}` in a log line or panic message exposes the key. `SigningKey` (`dsa/signing.rs`) correctly omits its scalar.

### 2. `d = n - 1` accepted
SM2 restricts the private key to `[1, n-2]` because signing needs `(1 + d)^-1`. Import succeeds, `try_sign` always fails, and the infallible `signature::Signer::sign` panics. With the corresponding public key `-G`, verification no longer depends on `s` (`s = 1, 2, 12345` all verify for a fixed `r`).

### 3. No zeroization
`sm2/src` has no `Drop`/`zeroize`; per-signature `k`, `(1+d)^-1`, the PKE ephemeral `k`, the shared point and the KDF buffer are never wiped.

(Related, already public: #2028 all-zero KDF output / empty C2. The fork implements that check as a constant-time flag combined with the C3 compare.)

**Fixes:** drop the field and `finish_non_exhaustive()`; reject `(Scalar::ONE + d).is_zero()` in `from_nonzero_scalar` (all constructors route through it); `Drop`/`ZeroizeOnDrop` on both key types and `Zeroizing` around per-operation secrets. Implemented with tests in https://github.com/aburan28/rust-elliptic-curves/pull/2 (commit 77f7f62).
