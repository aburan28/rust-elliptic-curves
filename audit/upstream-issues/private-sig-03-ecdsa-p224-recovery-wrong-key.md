<!--
target repository: RustCrypto/signatures
channel: PRIVATE security advisory: https://github.com/RustCrypto/signatures/security/advisories/new
suggested severity: Low-Medium
audit finding ids: F-F3
-->
# ecdsa: P-224 public-key recovery returns a wrong key without error on 64-bit targets

**Affected:** `ecdsa` 0.17.x `src/recovery.rs` (~lines 370-392) together with `elliptic-curve` 0.14.3 `src/field.rs` (`uint_to_bytes`), with `p224` on 64-bit targets.

On 64-bit, `p224`'s `Uint` is `U256` while the field encoding is 28 bytes. Recovery computes `x' = r + n` with `checked_add(&C::ORDER)`, which does not overflow a `U256`, then `uint_to_bytes` slices the big-endian bytes to the field width and silently drops the top 4 bytes. The point is then decompressed from `x' = r + n - 2^224` and recovery returns `Ok(wrong key)` with no verification:

```
40 honest P-224 signatures, recovery ids 2/3:
recovered-and-verifies = 0, recovered-but-signature-INVALID = 46, err = 34
```

**Fix:** reject when `r + n` does not fit in the field width (or `>= p`), and verify the recovered key against the signature before returning it (as 0.16 did). `uint_to_bytes` should fail rather than truncate.
