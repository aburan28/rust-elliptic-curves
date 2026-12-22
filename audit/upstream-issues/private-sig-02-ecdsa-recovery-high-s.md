<!--
target repository: RustCrypto/signatures
channel: PRIVATE security advisory: https://github.com/RustCrypto/signatures/security/advisories/new
suggested severity: Medium
audit finding ids: C-F1
-->
# ecdsa 0.17: public-key recovery accepts high-S signatures (regression from 0.16)

**Affected:** `ecdsa` 0.17.x, `src/recovery.rs` (`recover_from_prehash`).

`verify_prehashed` rejects high-S when `C::NORMALIZE_S` is set, but recovery ends with `Self::from_affine(pk.to_affine())` and never checks `s.is_high()`. 0.16 ended recovery with `vk.verify_prehash(...)?`, which enforced it. Anyone holding a valid `(r, s, v)` can submit `(r, n - s, v ^ 1)` and recover the same signer:

```
0.17: high-S: verify_prehash rejects = true, recover_from_prehash returns signer key = true
0.16: recover high-S ok = false
```

This breaks replay/dedup logic keyed on signature bytes in recovery-based authentication (the Ethereum-style flow for which `NORMALIZE_S` exists).

**Fix:** return `Err` when `C::NORMALIZE_S && bool::from(s.is_high())` in recovery, or verify after recovering.
