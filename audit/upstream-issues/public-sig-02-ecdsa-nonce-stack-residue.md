<!--
target repository: RustCrypto/signatures
channel: public issue: https://github.com/RustCrypto/signatures/issues/new
suggested severity: Low
audit finding ids: C-F4
-->
# ecdsa: per-signature nonce and k_inv are Copy temporaries left on the stack

**Affected:** `ecdsa` 0.17.x, `src/hazmat.rs` (`sign_prehashed`, `sign_prehashed_rfc6979`).

`SigningKey` zeroizes on drop, but the per-signature `k`, `k_inv` and the `k_bytes` buffer are `Copy` values that are never wiped. A stack scan after signing on x86-64 found one full copy of `k` and all four 64-bit limbs present. `k` plus the public signature gives `d = (s*k - z)/r`.

**Fix:** wrap `k`, `k_inv` and `k_bytes` in `Zeroizing` (and `rfc6979::KGenerator` could expose a zeroizing fill). Best effort only, but it removes the easy copies.
