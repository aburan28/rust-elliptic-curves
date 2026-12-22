# Technical details: nine vulnerabilities in RustCrypto elliptic-curve crates

Attachment to a CERT/CC vulnerability report. Vendor: RustCrypto (GitHub organization `RustCrypto`). Reference versions: RustCrypto/elliptic-curves `master` at 42d76c2 (December 2026), `ed448-goldilocks` 0.14.0-pre.15, `x448` 0.14.0-pre.12, `sm2` 0.14.0, `ecdsa` 0.17.0 and 0.17.1, `elliptic-curve` 0.14.3.

Each section below is self-contained: affected code, mechanism, observed behaviour, impact and a fix. Patches for items 1, 2, 4 and 5 (and the non-security hardening items that accompany them) exist as commit `77f7f62` on the public branch behind https://github.com/aburan28/rust-elliptic-curves/pull/2; the maintainers may take them as-is. Items 3 and 6 to 9 are unpatched.

## Severity summary (reporter's suggestion; CERT/CC's own assessment governs)

| # | Vulnerability | CWE | Suggested CVSS 3.1 vector | Score | Note |
|---|---|---|---|---|---|
| 1 | x448 / ed448-goldilocks: low-order check bypassed by u = p, p+1; ladder returns [k+1]P for odd k | CWE-20, CWE-682 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` | 5.9 | 7.4 (C:H/I:H) where the DH output authenticates the peer |
| 2 | ed448-goldilocks: non-canonical scalar/point encodings accepted; Reduce impls wrong; into_subgroup = 4P | CWE-20, CWE-682 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` | 5.3 | higher if a consumer derives nonces through Reduce |
| 3 | ed448-goldilocks: Decaf448 affine coset exposure (ECDH mismatch, scalar parity leak) | CWE-203, CWE-682 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:L` | 4.8 |  |
| 4 | sm2: DecryptingKey Debug prints the private scalar; d = n-1 accepted (sign panics); no zeroization | CWE-215, CWE-248, CWE-226 | `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N` | 5.3 | key disclosure wherever Debug output reaches a log |
| 5 | ed448-goldilocks: from_coordinates accepts the order-4 point (1,0); Elligator returns off-curve (0,0); scalar mul drops torsion | CWE-20, CWE-682 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` | 5.9 |  |
| 6 | ecdsa 0.17: minimum prehash length removed; empty/short prehash gives z = 0, keyless forgery verifies | CWE-347, CWE-20 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N` | 5.9 |  |
| 7 | ecdsa 0.17: public-key recovery accepts high-S signatures (regression) | CWE-347 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` | 5.3 |  |
| 8 | ecdsa: P-224 public-key recovery returns a wrong key without error on 64-bit | CWE-197, CWE-682 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N` | 3.7 |  |
| 9 | elliptic-curve: ecdh::diffie_hellman accepts the identity (all-zero secret); NonIdentity::from_bytes_unchecked yields an identity PublicKey | CWE-20 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` | 5.9 |  |

CVSS Attack Complexity is rated High where exploitation depends on how the consuming protocol uses the primitive (for example whether a Diffie-Hellman output authenticates the peer, or whether a prehash of attacker-chosen length can reach the verifier).

## Public references

- Full audit report, appendices and proof-of-concept sources: `audit/` on the branch behind https://github.com/aburan28/rust-elliptic-curves/pull/2 (public since 2026-12-22).
- Fix commit: `77f7f62` on the same branch (`ed448-goldilocks`, `x448`, `sm2`, `primeorder`, `p521`), each fix with a regression test observed failing before it.
- Already tracked by the vendor, not included here: RustCrypto/elliptic-curves#2028 (sm2 all-zero KDF output), RUSTSEC-2026-0662 (P-521 nonce reuse via `ecdsa` 0.17.0, fixed in 0.17.1 / `p521` 0.14.1).

---

# 1. x448 / ed448-goldilocks: low-order check bypassed by non-canonical u (p, p+1); Montgomery ladder returns [k+1]P for odd k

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

---

# 2. ed448-goldilocks: non-canonical scalar and point encodings accepted; Reduce impls wrong; into_subgroup returns 4P

**Affected:** `ed448-goldilocks` 0.14.0-pre.15 (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

### a. Scalar range check uses OR where AND is required
`edwards/scalar.rs`, `from_canonical_bytes`:
```rust
let is_valid = bytes[56].ct_eq(&0) | (bytes[55] >> 6).ct_eq(&0);
```
Every scalar below `l` already satisfies the second term, so byte 56 is never checked: 256 accepted encodings per scalar via `from_repr` / `TryFrom<&[u8]>`. The built-in Ed448 verifier has a separate, correct check, so signatures are unaffected; generic consumers of `PrimeField::from_repr` are.

### b. `Reduce` / `ReduceNonZero` implementations (`field/scalar.rs`)
- `Reduce<U448>` and `From<U448>` subtract `l` once, but the input may be up to ~`4l`: `reduce(2^448 - 1)` is non-canonical, `From(2l).is_zero() == false`.
- `Reduce<U896>` ends in `.split().1`, which is the **high** half: `reduce(U896::from(5)) == 0`, `reduce(U896::MAX) == 2^448 - 1`. `ReduceNonZero<U896>` likewise (`5 -> 1`).
- `Reduce<ScalarBytes<Ed448>>` always panics (57 bytes into `U448::from_le_slice`).
Catastrophic if any caller derives nonces through them (`hash_to_scalar`, `Reduce`-based wide reduction). The internal signer uses its own correct wide reduction.

### c. Non-canonical point decoding (`edwards/affine.rs`, `decompress_unchecked`)
Accepts `y >= p` (e.g. `p + 19`), non-zero bits in the 7 padding bits of byte 56 (128 variants per point), and `x = 0` with the sign bit set. RFC 8032 §5.2.3 requires all three to fail. `VerifyingKey` equality and hashing compare bytes, so one key has >= 128 encodings (blocklist / dedup bypass, consensus divergence). Third parties cannot use it for signature malleability because the hash covers the raw bytes.

### d. `CofactorGroup::into_subgroup` returns `clear_cofactor()` (= `4P`) instead of `self`
`edwards/extended.rs`. The trait contract is "returns `self` if it is contained in the prime-order subgroup". `G.into_subgroup() == G` is false, `== 4G` true.

### e. `CompressedEdwardsY::IDENTITY` is all zeros
That encodes `y = 0`, i.e. an order-4 point that fails `decompress()`; the identity is `(0, 1)`.

**Fixes:** `&` instead of `|`; full reductions via `rem_vartime` / `rem_wide_vartime` and the wide byte path; canonical checks (`FieldElement::from_repr(y).is_some()`, `(sign & 0x7f) == 0`, `!(x.is_zero() & sign_bit)`); `CtOption::new(self, self.is_torsion_free())`; `IDENTITY` with `bytes[0] = 1`. All implemented with tests in https://github.com/aburan28/rust-elliptic-curves/pull/2 (commit 77f7f62).

---

# 3. ed448-goldilocks: Decaf448 affine coordinates expose the coset representative (ECDH mismatch, 1-bit scalar leak)

**Affected:** `ed448-goldilocks` 0.14.0-pre.15, `Decaf448` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

Decaf points are equivalence classes. `DecafPoint` equality is correct, but `DecafAffinePoint` (`decaf/affine.rs`) compares raw `x, y`, and its `AffineCoordinates` impl returns a representative's coordinate. Because `Decaf448: CurveArithmetic`, the generic `elliptic_curve::ecdh::diffie_hellman` uses `x()` of whichever representative the arithmetic produced as the shared secret.

Measured over 200 random points:
```
P vs decode(encode P):  DecafPoint == 200/200      DecafAffinePoint == 105/200
ECDH shared x equal (both sides): 135/200
```
A peer that sends an encoding decoding to `bG + (0, -1)` observes whether the victim's `x(k * B)` matches its own exactly: it does iff `k` is even. Over 500 trials the parity of the victim's scalar was recovered 500/500 times. Each key-confirmation round therefore leaks one bit of a static scalar.

**Fix options:** canonicalise (encode -> decode) before `x()`, `y()` and affine equality; or do not implement `AffineCoordinates` / generic ECDH for `Decaf448` and document that only the encoding is a group element. Not fixed in the fork; this needs a design decision.

---

# 4. sm2: DecryptingKey Debug prints the private scalar; d = n-1 accepted and makes sign() panic; no zeroization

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

---

# 5. ed448-goldilocks: from_coordinates accepts the order-4 point (1,0) (generic ECDH yields zero); Elligator returns off-curve (0,0); scalar mul drops torsion

**Affected:** `ed448-goldilocks` 0.14.0-pre.15 (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

1. **`AffinePoint::from_coordinates`** (`edwards/affine.rs`) checks only the curve equation, so it accepts the order-4 point `(1, 0)` and junk in byte 56. `PublicKey<Ed448>::from_affine` accepts it and `elliptic_curve::ecdh` with it returns an all-zero shared secret. The byte decoder rejects torsion; the coordinate constructor must too (check `is_torsion_free()` and canonical encodings).

2. **Elligator map** (`edwards/affine.rs`, ~line 101) has no zero-denominator handling: for `u in {0, +1, -1}` it returns the off-curve point `(0, 0)`, which then absorbs everything under addition (`(0,0) + G == (0,0)`). Inputs `u = 0, ±1` are reachable from `hash_to_curve` with probability ~2^-446 per hash but trivially by direct callers of `map_to_curve`/`elligator`. RFC 9380 §6.8.2 requires the exceptional case to map to a defined point.

3. **`EdwardsPoint::scalar_mul`** divides the scalar by 4 and multiplies through the 4-isogeny, which drops any torsion component: `(G + T) * 1 == G`. This contradicts `PrimeGroup`/`Group` semantics for points with torsion (which `from_coordinates` currently admits) and silently changes results compared with `mul_vartime` paths that do not go through the isogeny.

**Fixes:** torsion and canonicality checks in `from_coordinates`; RFC 9380 exceptional-case handling in the Elligator map (constant-time select of the defined output); either reject torsion at every constructor so the isogeny trick is sound, or document that `EdwardsPoint` is the prime-order quotient. Not fixed in the fork.

---

# 6. ecdsa 0.17: minimum prehash length removed; empty/short prehash gives z = 0 and a keyless forgery verifies

**Affected:** `ecdsa` 0.17.0 and 0.17.1 (`src/hazmat.rs`, `bytes2scalar`), `rfc6979` 0.6.0.

0.17 zero-pads any prehash length, so `[]`, `[0]` and `[0; 32]` all give `z = 0`. With `z = 0` the verification equation degenerates: `R = a*Q`, `r = x(R)`, `s = r/a` is a valid signature for any public key without the private key. `verify_prehash(&[])` and `verify_prehash(&[0])` accept such a signature (`true` on P-256 and k256); `sign_prehash(&[])` signs in release and panics in debug (`rfc6979`'s `debug_assert!(!b.is_empty())`).

Protocols that verify prehashes of attacker-controlled length (or where a length-0 prehash can be reached through an empty digest) are affected. 0.16 had a minimum-length check in `PrehashSigner`/`PrehashVerifier`.

**Fix:** restore a minimum prehash length (e.g. >= `C::FieldBytesSize / 2` or exactly the digest size) in `sign_prehash`, `verify_prehash` and recovery, and make the empty-input check in `rfc6979` a hard error.

---

# 7. ecdsa 0.17: public-key recovery accepts high-S signatures (regression from 0.16)

**Affected:** `ecdsa` 0.17.x, `src/recovery.rs` (`recover_from_prehash`).

`verify_prehashed` rejects high-S when `C::NORMALIZE_S` is set, but recovery ends with `Self::from_affine(pk.to_affine())` and never checks `s.is_high()`. 0.16 ended recovery with `vk.verify_prehash(...)?`, which enforced it. Anyone holding a valid `(r, s, v)` can submit `(r, n - s, v ^ 1)` and recover the same signer:

```
0.17: high-S: verify_prehash rejects = true, recover_from_prehash returns signer key = true
0.16: recover high-S ok = false
```

This breaks replay/dedup logic keyed on signature bytes in recovery-based authentication (the Ethereum-style flow for which `NORMALIZE_S` exists).

**Fix:** return `Err` when `C::NORMALIZE_S && bool::from(s.is_high())` in recovery, or verify after recovering.

---

# 8. ecdsa: P-224 public-key recovery returns a wrong key without error on 64-bit targets

**Affected:** `ecdsa` 0.17.x `src/recovery.rs` (~lines 370-392) together with `elliptic-curve` 0.14.3 `src/field.rs` (`uint_to_bytes`), with `p224` on 64-bit targets.

On 64-bit, `p224`'s `Uint` is `U256` while the field encoding is 28 bytes. Recovery computes `x' = r + n` with `checked_add(&C::ORDER)`, which does not overflow a `U256`, then `uint_to_bytes` slices the big-endian bytes to the field width and silently drops the top 4 bytes. The point is then decompressed from `x' = r + n - 2^224` and recovery returns `Ok(wrong key)` with no verification:

```
40 honest P-224 signatures, recovery ids 2/3:
recovered-and-verifies = 0, recovered-but-signature-INVALID = 46, err = 34
```

**Fix:** reject when `r + n` does not fit in the field width (or `>= p`), and verify the recovered key against the signature before returning it (as 0.16 did). `uint_to_bytes` should fail rather than truncate.

---

# 9. elliptic-curve: ecdh::diffie_hellman accepts the identity AffinePoint and returns an all-zero secret; NonIdentity::from_bytes_unchecked is a safe fn that yields an identity PublicKey

**Affected:** `elliptic-curve` 0.14.3, `src/ecdh.rs` (`diffie_hellman`), `src/point/non_identity.rs`, `src/public_key.rs`.

1. `ecdh::diffie_hellman(secret, public: impl Borrow<AffinePoint<C>>)` performs no identity check and `SharedSecret::new` takes `point.x()`:
```
p256 / bp256r1 / sm2 / p521:  ECDH(k, IDENTITY) = 0000...00
```
`AffinePoint::from_sec1_point` and serde for `AffinePoint` accept `00` as the identity, so a caller that parses a peer key as `AffinePoint` instead of `PublicKey` can be forced to a known shared secret. (`EphemeralSecret::diffie_hellman` and `SecretKey::diffie_hellman` take `&PublicKey` and are safe; off-curve points cannot reach the function through safe API.)

2. `NonIdentity::<AffinePoint>::from_bytes_unchecked(&[0; 33])` returns the identity wrapped in `NonIdentity`, and `From<&NonIdentity<P>> for PublicKey` carries it into a `PublicKey` whose invariant is "not the identity". `primeorder` implements "unchecked" as fully checked, so the only thing skipped is the `NonIdentity` invariant itself.

**Fix:** take `NonIdentity<AffinePoint>` / `&PublicKey` in `diffie_hellman` (or check `is_identity` and return an error), and keep the identity check in `NonIdentity::from_bytes_unchecked`.
