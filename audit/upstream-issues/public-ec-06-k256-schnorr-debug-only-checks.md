<!--
target repository: RustCrypto/elliptic-curves
channel: public issue: https://github.com/RustCrypto/elliptic-curves/issues/new
suggested severity: Low
audit finding ids: C-F4, C-F5, C-F6
-->
# k256 Schnorr: verify-after-sign only under debug_assertions; masked key left on the stack; Signer::sign hashes the message undocumented

**Affected:** `k256` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

1. `k256/src/schnorr/signing.rs`: `#[cfg(debug_assertions)] self.verifying_key.verify_prehash(msg, &sig)?;` The verify-after-sign countermeasure against fault attacks disappears in release builds, which is exactly where deterministic (fixed-aux) signing is deployed. Either make it unconditional or remove it and document.
2. The per-signature masked key `t` and nonce `k` are `Copy` temporaries that are never wiped; a stack scan after signing found all 4 limbs of each. Wrap them in `Zeroizing`.
3. `Signer::sign(m)` signs `SHA-256(m)`, not `m` (`verify_raw(m) = false`, `verify_raw(SHA256(m)) = true`), which the module docs do not state. BIP-340 signs the message directly; document the behaviour or provide `sign_raw`.
4. `Signature::from_bytes` rejects `s = 0`, which BIP-340 does not (it only rejects `s >= n`); unreachable in practice but a conformance nit.
