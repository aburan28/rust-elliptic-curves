<!--
target repository: RustCrypto/elliptic-curves
channel: PRIVATE security advisory: https://github.com/RustCrypto/elliptic-curves/security/advisories/new
suggested severity: High
audit finding ids: D-F1, D-F2
-->
# x448 / ed448-goldilocks: low-order check bypassed by non-canonical u (p, p+1); Montgomery ladder returns [k+1]P for odd k

**Affected:** `ed448-goldilocks` 0.14.0-pre.15, `x448` 0.14.0-pre.12 (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

## 1. Low-order check bypass

`MontgomeryPoint::is_low_order` (`ed448-goldilocks/src/montgomery.rs`) compares the raw 56 input bytes against the canonical encodings of `u = 0, 1, p-1`. The ladder reduces `u` modulo `p` (`FieldElement::from_bytes` is a full Montgomery reduction), so the encodings `u = p` and `u = p + 1` behave as `0` and `1`. They are the only non-canonical encodings of low-order points below `2^448` (since `2p - 1 > 2^448`), and both pass the check.

`x448::PublicKey::from_bytes` accepts them, `x448()` returns `Some(all-zero)`, and `EphemeralSecret::diffie_hellman` / `StaticSecret::diffie_hellman` return an all-zero shared secret with no error. The `NOTE(security)` comment in `diffie_hellman` assumes a check that never happens.

```
u = 0, 1, p-1 : PublicKey::from_bytes = false, x448() = None            (correct)
u = p, p+1    : PublicKey::from_bytes = true,  x448() = Some(00..00), diffie_hellman = 00..00
u = 2^448-1   : accepted, nonzero result                                 (correct: RFC 7748 requires reduction)
```

A peer sending `u = p` forces every victim to the same known shared secret.

**Fix:** compare reduced field elements (`u.is_zero() | u.ct_eq(&ONE) | u.ct_eq(&MINUS_ONE)`). Optionally expose an RFC 7748 §6.2 all-zero check for callers of `from_bytes_unchecked`. Implemented in https://github.com/aburan28/rust-elliptic-curves/pull/2 (commit 77f7f62) with tests for `p`, `p+1`, and `2^448-1`.

## 2. Ladder off-by-one

`impl Mul<&EdwardsScalar> for &MontgomeryPoint` ends its loop with `swap = bit;` and converts `x0` without the final `conditional_swap`. For every odd scalar the result is `[k+1]P`:

```
[1]G == [2]G: true   [3]G == [4]G: true   [5]G == [6]G: true
[2]([3]G) == [6]G: false
```

`x448` itself is unaffected because clamping makes scalars even (and the only existing test uses scalar 200), but `MontgomeryPoint * EdwardsScalar` is public API; any protocol using it with arbitrary scalars gets wrong results and a 1-bit scalar collision.

**Fix:** `ProjectiveMontgomeryPoint::conditional_swap(&mut x0, &mut x1, Choice::from(swap))` after the loop. Implemented in https://github.com/aburan28/rust-elliptic-curves/pull/2; test compares the ladder with `EdwardsPoint::scalar_mul` for 1..=64, `u64::MAX`, `l-2`, `l-1`.
