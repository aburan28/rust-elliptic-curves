<!--
target repository: RustCrypto/signatures
channel: PRIVATE security advisory: https://github.com/RustCrypto/signatures/security/advisories/new
suggested severity: Medium
audit finding ids: C-F2, F-F5
-->
# ecdsa 0.17: minimum prehash length removed; empty/short prehash gives z = 0 and a keyless forgery verifies

**Affected:** `ecdsa` 0.17.0 and 0.17.1 (`src/hazmat.rs`, `bytes2scalar`), `rfc6979` 0.6.0.

0.17 zero-pads any prehash length, so `[]`, `[0]` and `[0; 32]` all give `z = 0`. With `z = 0` the verification equation degenerates: `R = a*Q`, `r = x(R)`, `s = r/a` is a valid signature for any public key without the private key. `verify_prehash(&[])` and `verify_prehash(&[0])` accept such a signature (`true` on P-256 and k256); `sign_prehash(&[])` signs in release and panics in debug (`rfc6979`'s `debug_assert!(!b.is_empty())`).

Protocols that verify prehashes of attacker-controlled length (or where a length-0 prehash can be reached through an empty digest) are affected. 0.16 had a minimum-length check in `PrehashSigner`/`PrehashVerifier`.

**Fix:** restore a minimum prehash length (e.g. >= `C::FieldBytesSize / 2` or exactly the digest size) in `sign_prehash`, `verify_prehash` and recovery, and make the empty-input check in `rfc6979` a hard error.
