# Appendix A: primeorder / short-Weierstrass audit

Agent report (A-primeorder), delivered 2026-12-22. Scratch project: `/tmp/claude-0/s/304957330756/scratchpad/A-primeorder`.

## 1. Summary

- **One real bug, CONFIRMED (Medium).** On `bignp256`, SEC1-compressed encoding uses the wrong parity bit, so about half of all points silently decode to **-P**. This hits `GroupEncoding`, `serde` for points, `to_sec1_point(true)` and `VerifyingKey`. The cause is that `sec1` reads the last byte of `y` as the least significant one, but this curve serializes field elements little-endian.
- **The core group law is sound.** A differential test against an independent `num-bigint` affine reference found no arithmetic mismatch on 11 curve instantiations. It covered addition, mixed addition, doubling, all multiplication paths, batch normalization and the exceptional cases.
- **No secret-dependent branch or address in the constant-time paths.** Checked with valgrind/memcheck on poisoned secrets: x86-64, release profile, default backends. The vartime control lit up as expected. The one flag raised was a benign always-succeeding `unwrap` in `ff`.
- **No missing validation on the public-key path.** Off-curve points, `x >= p`, hybrid tags and identity are rejected everywhere tested.
- **The rest is low severity or informational:** the non-standard `0x05` compact tag is always accepted, ECDH with an identity `AffinePoint` returns all zeros, fixed-size encoders panic on identity, and a few hardening gaps.

`EC` = `~/.cargo/registry/src/*/elliptic-curve-0.14.3/src`, `SEC1` = `…/sec1-0.8.1/src`.

## 2. Findings

### F1. bignp256: compressed encoding uses the wrong parity bit, so P becomes -P about 50% of the time
**Severity:** Medium. High for any protocol that transports compressed Bign points. **Status:** CONFIRMED

**Locations**
- `SEC1/point.rs:566-568`, encoder:
  ```rust
  // Is the y-coordinate odd in the SEC1 sense: `self mod 2 == 1`?
  if y.as_ref().last().expect("empty y-coordinate") & 1 == 1 {
  ```
- `primeorder/src/affine.rs:391-398`: `to_sec1_point` passes `self.y.to_repr()` unchanged.
- `primeorder/src/affine.rs:327-328` (`GroupEncoding::to_bytes`) and `:557` (serde) always compress.
- `primeorder/src/affine.rs:192`, decoder: `beta.is_odd().ct_eq(&y_is_odd)`. This uses the true numeric parity, so it is correct.
- `bignp256/src/lib.rs:154`: `FIELD_ENDIANNESS = LittleEndian`.
- `bignp256/src/ecdsa/verifying.rs:206` exposes `to_sec1_point(compress)`.

**Mechanism.** For little-endian `y`, `last()` is the most significant byte, so the tag encodes bit 248 of `y`. The decoder interprets it as bit 0. The two are independent, so half of all points come back negated. No error is raised, because -P is a valid point.

**Impact**
- No attacker is needed; this is silent corruption.
- A round-tripped verifying key rejects valid signatures.
- Any protocol that serializes commitments or shares via `GroupEncoding` or serde gets sign-flipped points (Pedersen, DKG, threshold schemes, PAKE).
- Compressed output does not interoperate with a correct encoder or decoder.
- x-only ECDH is unaffected, because x(P) = x(-P).
- Bign's default is uncompressed (`COMPRESS_POINTS = false`), and `bignp256::PublicKey::to_bytes` and its SPKI path use untagged x‖y. That is why this is Medium and not High.
- No existing bignp256 test covers a compressed round trip.

**Reproduction.** `src/bin/probe.rs` and `src/bin/bign.rs` in the scratch project:
```rust
ProjectivePoint::from_bytes(&p.to_bytes()).unwrap() == -p
VerifyingKey::from(PublicKey::from_sec1_point(vk.to_sec1_point(true)).unwrap()).verify(msg, &sig)
```
```
bignp256 over 1000 points decoded to -P: sec1-compressed 478, GroupEncoding 478, serde 478, PublicKey 478
bignp256 VerifyingKey -> to_sec1_point(true) -> PublicKey::from_sec1_point: valid sig verifies 102, REJECTED (key negated) 98
```
All ten big-endian curves had 0 flips.

**Fix**
- In `AffinePoint::to_sec1_point`, when `compress` is set, derive the tag from `self.y.is_odd()` rather than from the bytes. Alternatively, give `sec1` an endianness-aware or explicit-tag constructor.
- `EncodedPoint::compress()` in `sec1` shares the flaw and needs the same treatment.
- Add a compressed round-trip test to the shared `test_projective_arithmetic!` macro in `primeorder/src/dev.rs`.

### F2. Non-standard `0x05` "compact" tag always accepted, giving non-canonical encodings
**Severity:** Low. **Status:** CONFIRMED

**Locations**
- `SEC1/point.rs:533` (`5 => Ok(Tag::Compact)`)
- `primeorder/src/affine.rs:225` (`Coordinates::Compact { x } => Self::decompact(x)`)

**Mechanism.** `05‖x` decodes to the point with y = min(y, p-y). This happens regardless of the curve's `PointCompaction::COMPACT_POINTS`. It is reachable from `PublicKey::from_sec1_bytes`, `ecdsa::VerifyingKey::from_sec1_bytes` and the fixed-width `GroupEncoding::from_bytes`. The last means `from_bytes(b).to_bytes() != b` for accepted input.
```
p256 tag 05: accepted by VerifyingKey+GroupEncoding, 200/200; same key 100, negated 100
```

**Impact**
- Encoding malleability matters where raw key or commitment bytes are hashed, deduplicated, allow-listed or used as transcript input.
- It also creates a parser differential against implementations that accept only 02, 03 and 04.
- It does not forge anything by itself.

**Fix.** Gate `Compact` on `C::COMPACT_POINTS`. At minimum, reject tag 05 in `GroupEncoding::from_bytes`.

### F3. `ecdh::diffie_hellman` accepts the identity and returns an all-zero secret
**Severity:** Low (API misuse hazard). **Status:** CONFIRMED

**Location:** `EC/ecdh.rs:61`. It takes `impl Borrow<AffinePoint<C>>`, performs no identity check, and `SharedSecret::new` takes `point.x()`.
```
p256 / bp256r1 / sm2 / p521  ECDH(k, IDENTITY) = 0000…00
```

**Impact**
- `AffinePoint::from_sec1_point` and serde for `AffinePoint` both accept `00` as identity.
- A caller who parses a peer key as `AffinePoint` instead of `PublicKey` can be forced to a known shared secret.
- `EphemeralSecret::diffie_hellman` and `SecretKey::diffie_hellman` take `&PublicKey` and are safe.
- **Off-curve points cannot reach this function through safe public API.** The coordinate fields are `pub(crate)`, and every byte or coordinate constructor checks the curve equation.

**Fix.** Take `NonIdentity<AffinePoint>` or `&PublicKey`, or at least document the hazard.

### F4. `to_compressed_point()` / `to_uncompressed_point()` panic on identity
**Severity:** Low (DoS). **Status:** CONFIRMED

**Location:** `EC/sec1.rs:92` and `:99`. `ret.copy_from_slice(self.to_sec1_point(true).as_bytes())` copies 1 byte into a 33-byte or 65-byte buffer.
```
IDENTITY.to_compressed_point panics: true
IDENTITY.to_uncompressed_point panics: true
```

**Impact.** Remotely reachable only if an application deserializes an `AffinePoint` or `ProjectivePoint` (identity allowed), or computes a sum the peer can cancel to O, and then re-encodes it. `GroupEncoding::to_bytes` handles identity correctly at `affine.rs:327-331`.

**Fix.** Copy into `ret[..encoded.len()]`, as `to_bytes` does.

### F5. `NonIdentity::from_bytes_unchecked` is a safe function that can produce an identity `PublicKey`
**Severity:** Info. **Status:** CONFIRMED

**Location:** `EC/point/non_identity.rs:231`, then `From<&NonIdentity<P>> for PublicKey` at `EC/public_key.rs:278`.

- `NonIdentity::<AffinePoint>::from_bytes_unchecked(&[0; 33])` yields identity, and `PublicKey::from` carries it through (test printed `true`).
- The name warns callers. However, `primeorder` implements "unchecked" as fully checked, so the only thing skipped is the `NonIdentity` invariant itself.
- **Fix:** keep the identity check here.

### F6. Hardening notes
**Severity:** Info
- **Empty `lincomb` panics in debug builds only (CONFIRMED in debug).** `primeorder/src/projective.rs:537` has `debug_assert!(!digits.is_empty())`. `lincomb(&[])` panics, while `lincomb_vartime(&[])` returns identity. By reading, release returns identity.
- **Secret-derived temporaries are not zeroized (by reading).** `Radix16Decomposition` is a full encoding of the secret scalar. It is left on the stack after `mul`, `lincomb` and `BasepointTable::mul`, and it derives `Debug`. The type has no `Zeroize` or `Drop` implementation.
- **`EquationA*` mismatches are caught only by `debug_assert`** (`point_arithmetic.rs:34-52`). The in-tree curves are all correct; a downstream curve with the wrong marker would silently miscompute in release. A `const` assertion would be stronger.
- **bignp256 uses the general-a formulas although its a = p-3.** This is correct and only slower.

## 3. Verified safe

**Formulas and curve constants**

| Curve | Formula set | `a` |
|---|---|---|
| p192, p224, p256, p384, p521, sm2 | Alg. 4/5/6 (a = -3) | -3, correct |
| bp256t1, bp384t1 | Alg. 4/5/6 (a = -3) | -3, correct |
| bp256r1, bp384r1 | Alg. 1/2/3 (general a) | curve-specific, not -3 |
| bignp256 | Alg. 1/2/3 (general a) | p-3 |

- Each generator is on its curve and [n]G = O under the reference.
- The steps were read against the published structure; the differential test, not a line-by-line comparison with the paper's text, is the evidence.
- `EquationAIsZero` (Alg. 7/8/9) is used by no in-tree curve. Its actual source lines were run in Python over secp256k1 parameters: 169 point pairs including exceptional ones, all correct.

**Differential test, no arithmetic failures**
- 3600 add/sub/mixed operations per curve. Inputs were O, ±P, equal points with different Z, and (0:Y:0) with nontrivial Y. Doubling of every point was also checked.
- Scalars 0-17, n-1 to n-17, 2^k, 2^k-1, n-2^k, n-2^k+1, repeated-nibble patterns 7/8/9/f, (n±1)/2 and random values.
- 909-1165 scalars per curve up to 256 bits, covering every k. For p384, bp384 r1/t1 and p521: 583-767 scalars with every third k, to bound runtime.
- Each scalar went through `mul`, `mul_vartime` (wNAF), `mul_by_generator`, `mul_by_generator_vartime`, `mul_by_generator_and_mul_add_vartime`, `lincomb` and `lincomb_vartime`, including sums that cancel to O.
- Basepoint tables were enabled for p256, p384, p521, sm2 and bignp256.
- Scalar n is not representable: `from_repr(n)` is `None`.
- Harness ran with debug assertions on.

**Identity and normalization**
- `to_affine` with Z = 0 gives `IDENTITY` without panicking (`projective.rs:74-77`).
- `batch_normalize` with identity at first, middle, last, several and all positions does not disturb neighbours (`projective.rs:469-476`; `ff` skips zeros). Tested for the array and slice versions.
- Equality is correct for identity in any representation (`projective.rs:166-169`). Only (0:0:0) would compare equal to everything. It never arose from on-curve inputs, and zeroize yields a proper `IDENTITY`.

**SEC1 decoding (every curve)**
- The curve equation is checked for uncompressed points (`affine.rs:100-105`).
- Rejected: off-curve (x, y+1), swapped coordinates, (0, 0), x = p, x = p+i (for a decodable x = i), all-0xff, non-residue x, tags 01/06/07/08/84, wrong lengths, empty input.
- `PublicKey` rejects `00` (`EC/public_key.rs:191`), and `from_affine(IDENTITY)` returns an error (`:99`).
- y = 0 cannot occur on these curves, because an odd prime order excludes 2-torsion.

**Constant time**
- Table lookup scans all 8 entries and negates by selection (`tables/lookup.rs:41-64`).
- Recoding is branch-free, and the extra top digit absorbs the carry (`tables/radix16.rs:35-56`).
- valgrind on 10 curves (bp384t1 not run) reported **0** sites for: variable-base mul, `mul_by_generator`, add/double, `to_affine`, `ct_eq`, `is_identity`, SEC1 encoding and scalar inversion.
- `batch_normalize` reported 1 site per curve. It is `acc.invert().unwrap()` in `ff` `batch.rs:82`, where `acc` is a product of nonzero values, so the branch always goes the same way.
- The `mul_vartime` control reported 225-1493.

**Vartime call sites**
- In `ecdsa-0.17.0`: verification (`hazmat.rs:147,150`) and recovery (`recovery.rs:391`) only.
- In-tree: k256 Schnorr verification (`schnorr/verifying.rs:87`).
- Signing uses `mul_by_generator(k)` (`hazmat.rs:67`). ECDH and key derivation use the constant-time paths.
- `BlindedScalar::invert` uses `invert_vartime` after random masking (`EC/scalar/blinded.rs:96`), which is the intended design.

**OSSWU (p256, p384, p521)**
- 205 inputs per curve matched an independent RFC 9380 reference, including u = 0 and ±1.
- u = ±√(-1/Z) is a genuine second exceptional input here. It exists on all three curves because p ≡ 3 mod 4 and Z is a non-residue.
- `tv4` is never zero, so the `unwrap` at `osswu.rs:146` cannot fire. The bug class fixed in bignp256 by 9c61da6 does not exist here.

## 4. Open questions

- **Other consumers of little-endian `FieldBytes`.** F1 came from a big-endian assumption in a dependency. bignp256 is the only in-tree short-Weierstrass curve with this property, so its remaining paths through shared crates deserve a targeted look.
- **Constant time beyond x86-64.** One target and one compiler (rustc 1.97). ARM Thumb, RISC-V, wasm and the `bigint` backends are untested.
- **Compact tag intent.** Upstream may consider tag 05 acceptance deliberate, so check before filing F2.

## Reproduction

The scratch project is `/tmp/claude-0/s/304957330756/scratchpad/A-primeorder`. Set `CARGO_TARGET_DIR` to its `target/` directory.
- `cargo run --offline --bin scratch-primeorder` runs the differential test. As left on disk, `main` runs only the 384/521-bit curves plus SSWU. The other curves passed in an earlier run; re-add their `run::<…>` lines to repeat it. Allow about 10 minutes.
- `cargo run --offline --bin probe` and `--bin bign` reproduce F1-F5.
- `cargo build --release --offline --bin ct`, then `valgrind --error-limit=no target/release/ct`, runs the constant-time check.
- `python3 a0.py` runs the a = 0 formula check.

No repository files were modified.
