# Appendix B — primefield / fiat-crypto layer (PARTIAL: source reading only, no tests run)

Agent note: this audit was stopped by a safety classifier before any testing. Nothing below is CONFIRMED by execution. A relaunch of the testing portion was blocked by the auto-mode classifier, so the open items remain open.

## Looks sound on reading (not tested)
- Canonical decoding: `MontyFieldElement::from_bytes` goes through `from_uint`, which gates on `ct_lt(modulus)` (`primefield/src/monty.rs`). P-521 `FieldElement::from_uint` and P-256 `Scalar::from_repr` use the same kind of check. `from_slice` returns `None`/error on wrong length, no panic.
- Random sampling: `Field::try_random` uses rejection sampling in the generic Montgomery path, P-256 scalars and the P-521 field; brainpool, bign and SM2 types use the generic path (no modular bias expected). `NonZeroScalar` generation rejects and retries.
- Endianness fix c63dddf: the only `FromUniformBytes` impl found (search excluded k256 and ed448) is P-256's; it now reads little-endian input.
- Inversion: crypto-bigint `invert` is constant-time safegcd with fixed iteration count, returns none for zero; the fiat path is fixed-iteration Bernstein–Yang with a nonzero check. `invert_vartime` callers: ECDSA verification (public `s`); `BlindedScalar::invert` after multiplying by a random mask; ECDSA signing uses `k.invert()`.
- Square root: crypto-bigint `sqrt` uses constant-time selects, fixed loop bounds and a final `x² == value` check; P-256/P-521 field `sqrt` check the result.
- Selection/equality: Montgomery types delegate to constant-time crypto-bigint ops; P-521 equality compares canonical bytes, not limbs.
- P-521 loose/tight: separate Rust types keep loose values out of functions that need tight ones.

## Informational
- `Debug` on scalar types prints the canonical value; `ScalarValue` derives `Debug`. `NonZeroScalar`/`BlindedScalar` redact `Debug` but `NonZeroScalar` still prints through `Display`/hex formatting.

## Still open (do not treat as safe)
1. P-521 field parity (`is_odd` in `p521/src/arithmetic/field.rs`, callers in point compression and `sgn0`).
2. Constants (moduli, generators, roots of unity, `DELTA`, `TWO_INV`) not independently checked.
3. fiat-crypto backends: no differential testing on 64-bit or 32-bit (`--cfg cpubits="32"` is the documented override).
4. Boundary values near each modulus for decoding, parity, `is_high`, `to_bytes`, `sqrt`.
5. Single-subtraction `Reduce` impls (P-224, P-256, P-384, P-521) on out-of-range input.
6. Bias of single-width `Reduce` for brainpool, bign, SM2 moduli (theoretical numbers are in the literature appendix: brainpoolP256r1 single 256-bit reduction has max/min probability 1.328/n and 0.664/n).
