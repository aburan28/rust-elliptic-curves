<!--
target repository: RustCrypto/elliptic-curves
channel: public issue: https://github.com/RustCrypto/elliptic-curves/issues/new
suggested severity: Medium for generic consumers
audit finding ids: C-F3
-->
# k256: FieldElement implements PrimeField but violates it in release builds ((a+b)-b != a, sqrt_ratio panics on an unnormalised zero)

**Affected:** `k256` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)), both the 5x52 and 10x26 backends.

`k256/src/arithmetic/field.rs`: `Neg` and `Sub` always call `negate(1)` regardless of the operand's magnitude. `b - c` has magnitude 3, so negating it again underflows limbs; release builds wrap silently, debug builds panic (`field_impl.rs`, magnitude assertion). `ct_eq`, `eq`, `is_zero` and `is_odd` compare raw limbs, so an unnormalised zero is not zero.

1000 random trials on 64-bit, release:
```
a - (b - c)  wrong: 597 / 1000
(a + b) - b == a  false: 1000 / 1000
sqrt_ratio(4, 1 - 1): PANIC
(1 - 1).is_zero_vartime(): false
```
k256's own code normalises carefully and is correct. Any generic `ff`/`PrimeField` consumer, or a downstream protocol that uses `FieldElement` arithmetic directly, is not.

**Fix options:** weakly normalise inside the operator impls (`Sub`/`Neg` on the result magnitude), and normalise in `ct_eq`/`is_zero`/`is_odd`; or stop exporting `PrimeField` for the raw lazy-reduction type and expose a normalised wrapper. Not changed in the fork (performance trade-off for the maintainers to decide).
