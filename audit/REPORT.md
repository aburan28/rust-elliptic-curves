# Exotic Cryptographic Vulnerabilities in the RustCrypto Elliptic-Curve Stack

**An empirical deep dive into `RustCrypto/elliptic-curves` (fork `aburan28/rust-elliptic-curves`) and the crates it pins**

| | |
|---|---|
| Audited tree | `fcdc2af` "p256/p384/p521: gate arithmetic benchmarks behind required-features (#1998)", 2026-11-30 |
| Pinned dependencies (workspace `Cargo.lock`) | `elliptic-curve` 0.14.3, `ecdsa` 0.17.0 (**yanked**), `rfc6979` 0.6.0, `crypto-bigint` 0.7.11, `sec1` 0.8.1, `subtle` 2.6.1, `fiat-crypto` 0.3.0, `ctutils` 0.4.8, `zeroize` 1.9.2 |
| In-tree crates examined | p192, p224, p256, p384, p521, k256, bp256, bp384, bignp256, sm2, ed448-goldilocks, x448, primeorder, primefield, wnaf, hash2curve |
| Toolchain / target | rustc 1.97.0, x86_64-unknown-linux-gnu, release profile with debug info, valgrind memcheck |
| Date | 2026-12-22 |
| Repository changes | **None.** Everything under `audit/` is untracked; no source file was modified. |

---

## 1. Executive summary

This audit combined literature review, advisory-database analysis, differential testing against independent reference implementations, targeted exploit development, and compiled-binary constant-time verification (the ctgrind technique: Valgrind memcheck on secrets marked as undefined). Six specialist passes ran over the code; the results are consolidated here with the appendices holding the full evidence.

**The core arithmetic is sound. The vulnerabilities live at the edges.** Across 11 short-Weierstrass curve instantiations, 3.6 million wNAF cases, 960 `expand_message` vectors, and full RFC 8032/9496/7748 vector suites, no group-law or field-arithmetic mismatch against an independent reference was found. Compiled constant-time paths for scalar multiplication, ECDH and key generation showed zero secret-dependent branches or memory accesses on x86-64. Every confirmed vulnerability instead comes from one of five recurring failure modes:

1. **Two representations of one value** (non-canonical encodings compared byte-wise instead of value-wise).
2. **Width and unit mismatches** (bits vs bytes, 57-byte vs 448-bit, U256 vs 28 bytes, `usize` vs `u8`).
3. **Safety checks that exist only in debug builds** (`debug_assert!`, `#[cfg(debug_assertions)]`).
4. **Compiler-dependent constant-time behaviour** (a non-CT source compare that happens to compile branch-free at `-O3` but to `bcmp` at `-Oz`).
5. **Supply-chain state** (a yanked, key-leaking `ecdsa` release pinned in the lockfile, invisible to `cargo audit` because the affected crate is a path member).

### Headline findings

| # | Finding | Severity | Status | Where to fix |
|---|---|---|---|---|
| H1 | **P-521 deterministic ECDSA reuses the RFC 6979 nonce across distinct 66-byte prehashes; private key recovered.** Workspace pins `ecdsa` 0.17.0 (yanked). Same-prehash signatures across 0.17.0→0.17.1 also recover the key. | **Critical** (as pinned) | CONFIRMED, PoC | Lockfile / `p521` dependency bound (upstream #2010) |
| H2 | **X448 low-order-point check bypassed by non-canonical `u ∈ {p, p+1}`**; `diffie_hellman` returns an all-zero shared secret with no error. | **High** | CONFIRMED, PoC | `ed448-goldilocks/src/montgomery.rs`, `x448/src/lib.rs` |
| H3 | **Ed448 Montgomery ladder omits the final conditional swap**: `[k]G` returns `[k+1]G` for every odd `k`. | **High** (public API) | CONFIRMED | `ed448-goldilocks/src/montgomery.rs:98-108` |
| H4 | **Decaf448 affine coordinates expose the coset representative**: equality and generic ECDH disagree with the group; one bit of a victim's scalar leaks per key confirmation. | Medium | CONFIRMED | `ed448-goldilocks/src/decaf/affine.rs` |
| H5 | **`sm2::DecryptingKey` `Debug` prints the private scalar.** | High if logged | CONFIRMED | `sm2/src/pke/decrypting.rs:157-164` |
| H6 | **bignp256 compressed points decode to `−P` about half the time** (SEC1 parity bit read from the wrong end of a little-endian `y`). | Medium | CONFIRMED | `primeorder/src/affine.rs`, `sec1` |
| H7 | **Ed448 scalar/point canonicality**: OR-instead-of-AND range check (256 encodings per scalar), `Reduce<U896>` returns the high half, `Reduce<ScalarBytes>` always panics, verifier truncates context length to `u8`, points with `y ≥ p` accepted. | Medium | CONFIRMED | `ed448-goldilocks` scalar / affine / verifying_key |
| H8 | **`ecdsa` 0.17 regressions**: recovery accepts high-S; empty prehash accepted (keyless `z = 0` forgery); P-224 recovery returns wrong keys; `Signature::from_str` panics on non-ASCII. | Medium | CONFIRMED | `ecdsa` crate (RustCrypto/signatures) |
| H9 | **k256 `FieldElement` violates the `PrimeField` contract in release builds** (`(a+b)−b ≠ a`, `sqrt_ratio` panics on an unnormalised zero). | Medium for generic code | CONFIRMED | `k256/src/arithmetic/field.rs` |
| H10 | **SM2 PKE**: unverified plaintext written to the caller's buffer before the tag check; tag compare not CT by construction; no all-zero-KDF/empty-C2 rejection; `d = n−1` accepted then `sign()` panics; no zeroization. | Medium | CONFIRMED | `sm2/src/pke`, `sm2/src/dsa` (upstream #2001/#2028) |
| H11 | **bignp256 `hash_secret_to_curve` silently truncates to 32 bytes** (`H(x‖suffix) == H(x)`). | Medium (misuse) | CONFIRMED | `bignp256/src/swu.rs` |

Thirty-seven entries are catalogued in §4 (several bundle related items): Critical 1, High 3, Medium 11, Low–Medium 4, Low 13, Info 5. Everything marked CONFIRMED was reproduced by execution on this machine; items marked "by reading" were not.

### What was verified safe

Complete formulas (Renes–Costello–Batina) on all 11 curves, constant-time table lookups and scalar recoding, SEC1 decoding validation, RFC 6979 on 7 curves, OSSWU/SSWU/bake-SWU maps, `expand_message_xmd/xof`, wNAF decomposition, Ed448/Decaf448/X448 arithmetic against Python references, and the compiled constant-time behaviour of every scalar-multiplication and ECDH path tested. Details in §6.

### What could not be verified

The dedicated test pass for the `primefield`/fiat-crypto layer was stopped by a safety classifier before running; my attempt to relaunch its testing portion was denied by the auto-mode classifier ("Undermining Oversight"), and I did not route around that denial. The six open items are listed in §8. Other passes overlapped with three of them.

---

## 2. Scope and method

### 2.1 Question

"Exotic" was taken to mean vulnerability classes beyond textbook misuse: invalid-curve and small-subgroup attacks, non-canonical encodings, lazy-reduction magnitude bugs, bits2int and width mismatches, exceptional points in complete formulas and hash-to-curve maps, cofactor and torsion handling, Decaf/Ristretto coset semantics, deterministic-nonce pitfalls, fault-attack surfaces, compiler-induced constant-time violations, zeroization gaps, and panic-as-denial-of-service. The literature taxonomy behind this list (19 classes, ~104 references) is Appendix R2.

### 2.2 Division of labour

| Pass | Scope | Appendix |
|---|---|---|
| R1 | Rust ecosystem advisory record (RustSec, GHSA, unadvised fixes) | `appendix/R1-advisory-record.md` |
| R2 | Literature taxonomy of exotic EC vulnerability classes | `appendix/R2-literature-taxonomy.md` |
| A | `primeorder`: point arithmetic, SEC1, tables, OSSWU, batch normalisation | `appendix/A-primeorder.md` |
| B | `primefield` / fiat-crypto field layer | `appendix/B-primefield-partial.md` (**partial**, see §8) |
| C | `k256`: 5×52 / 10×26 fields, GLV, ECDSA recovery, BIP-340 | `appendix/C-k256.md` |
| D | `ed448-goldilocks`, `x448` | `appendix/D-ed448-x448.md` |
| E | `sm2` (SM2DSA, SM2PKE) | `appendix/E-sm2.md` |
| F | `hash2curve`, `wnaf`, `bignp256`, `ecdsa`/`rfc6979`/`elliptic-curve` glue | `appendix/F-hash2curve-wnaf-bign-ecdsa.md` |
| (self) | P-521 nonce PoC, cross-version PoC, X448 probe, ctgrind harness over 31 cases, workspace metrics, cargo-audit | `poc/` |

### 2.3 Controls and confounders

- **Reference oracles were independent of the code under test.** Python (`int` arithmetic, hashlib), `num-bigint` affine formulas, published RFC vectors, and OpenSSL where available.
- **Positive controls for constant-time analysis.** A deliberate secret-dependent branch (`control-branch`) and the library's own `invert_vartime` were run under the same harness; both lit up (16 and 572 errors). A hash-transparency check (`sm3-taint`) confirmed memcheck tracks taint through SM3 and SHA-256, so the absence of reports in the signing paths is meaningful rather than a tracking failure.
- **Each PoC includes a negative control.** The P-521 nonce PoC signs two 64-byte prehashes under the same construction and confirms distinct `r`.
- **Yanked versions were honoured.** The scratch harness copies the workspace `Cargo.lock`, so it exercises `ecdsa` 0.17.0 exactly as the fork pins it; a second copy with `cargo update -p ecdsa --precise 0.17.1` isolates the effect of the fix.
- **Build profile.** All constant-time measurements use the release profile at `opt-level = 3` with debug info, one target and one compiler. §8 lists what this does not cover.
- **Baseline.** `cargo test --workspace --release` passes: 54 test binaries, 0 failures (`/tmp/claude-0/s/304957330756/scratchpad/workspace-tests.log`). The bugs below are not caught by the existing suite.

---

## 3. Headline findings in detail

### H1. P-521 nonce reuse and private-key recovery (`ecdsa` 0.17.0, pinned) — Critical

**Mechanism.** Deterministic ECDSA derives the nonce `k` from the private key and the message representative. `rfc6979::bits2int` follows RFC 6979 and keeps the **leftmost** 521 bits of the prehash. `ecdsa::hazmat::bytes2scalar` in 0.17.0 truncates to 66 bytes and then calls `crypto_bigint::Uint::from_be_slice_truncated(bytes, 521)`, which keeps the **low** 521 bits (it masks the high limb). For a 66-byte prehash the two windows differ by 7 bits. Two prehashes that agree on the top 521 bits but differ in the low 7 bits therefore produce the **same `k`** with **different `z`**, which is the classic nonce-reuse condition.

```
ecdsa-0.17.0/src/hazmat.rs:164-172   bytes2scalar  -> from_be_slice_truncated(bytes, n_bits)  // low bits
rfc6979-0.6.0/src/lib.rs:146-160     bits2int      -> leftmost qlen bits                      // RFC 6979
crypto-bigint-0.7.11/src/uint/encoding.rs:329-345  truncate_be + mask_high_limb
```

**Proof of concept** (`poc/p521_nonce.rs`, run against the pinned lockfile):

```
RFC bits2int(h1)==bits2int(h2): true
signer z(h1)==z(h2):            false
NONCE REUSED (r1 == r2):        true
library verify(h1,sig1), verify(h2,sig2): true true
cross verify(h2,sig1):          false
PRIVATE KEY RECOVERED via (s1,s2): d = 004e97e0…3fc458e   (matches signer)
control: 64-byte prehashes share r: false
distinct r over the 128 prehashes sharing the top 521 bits: 1
```

The recovery is the textbook one: `k = (z1 − z2)/(s1 − s2)`, `d = (s1·k − z1)/r`. One hundred twenty-eight distinct prehashes collapse onto a single nonce.

**Cross-version hazard** (`poc/cross_version.py`, signatures from the 0.17.0 and 0.17.1 harness copies): signing the *same* 66-byte prehash under both versions yields the same `r` and different `s`, and `recovered d == signer's d: True`. Upgrading therefore does not retire the exposure of keys that signed long prehashes; they must be rotated. RUSTSEC-2026-0662 states this; the PoC reproduces it independently.

**Supply-chain state of this fork.**
- `Cargo.lock` resolves `ecdsa` 0.17.0, which crates.io has yanked (as has 0.17.0-rc.23). `p521` 0.14.0 is also yanked; 0.14.1 requires `ecdsa-core ^0.17.1`. The fork lacks upstream PR #2010.
- `cargo audit` (advisory DB of 2026-12-22, 1673 advisories) reports **only** `ecdsa 0.17.0: yanked`. RUSTSEC-2026-0662 is filed against `p521`, which is a workspace path member and so outside cargo-audit's registry scope; the `ecdsa`-side RUSTSEC-2026-0675 was **withdrawn on 2026-12-15** and consolidated into 0662. Downstream consumers pinning `p521` 0.14.0 from crates.io are flagged; in-tree development is not. Log: `/tmp/claude-0/s/304957330756/scratchpad/cargo-audit.log`.
- Standard-conformance view (Appendix F, F4): 15 of 15 P-521 signatures over 66/67/128-byte prehashes are rejected by a FIPS 186-5-conformant verifier even when nonce reuse is not at issue.

**Remediation.** `cargo update -p ecdsa --precise 0.17.1` and bump `p521`'s `ecdsa-core` requirement to `^0.17.1` (upstream #2010). Rotate any P-521 key that signed a prehash of 66 bytes or more under 0.17.0-rc.23 or 0.17.0. Keys used only through `Signer::sign` (64-byte SHA-512 digest) are unaffected.

### H2. X448 low-order check bypass through non-canonical `u` — High

`MontgomeryPoint::is_low_order` (`ed448-goldilocks/src/montgomery.rs:137-139`) compares the raw 56 input bytes against the canonical encodings of `u = 0, 1, p−1`. The ladder reduces modulo `p`, so `u = p` behaves as 0 and `u = p+1` as 1. These are the only two unreduced encodings below 2^448 (since `2p − 1 > 2^448`), and both pass the check. `x448::PublicKey::from_bytes` accepts them, `x448()` returns `Some(all-zero)`, and `StaticSecret::diffie_hellman` returns an all-zero shared secret with no error. The function carries a comment assuming a check that never happens.

```
u = 0, 1, p-1     : from_bytes=false  x448()=None             (correct)
u = p, p+1        : from_bytes=true   x448()=Some(00…00)  StaticSecret.diffie_hellman = 00…00
u = 2^448-1       : from_bytes=true   nonzero result          (RFC-conformant)
```

A peer sending `u = p` forces every victim to the same known key. The fix is to compare *reduced field elements*, and additionally to apply RFC 7748 §6.2's constant-time all-zero output check. (`poc/x448_probe.rs`; Appendix D, F1.)

### H3. Ed448 Montgomery ladder off-by-one — High for public API

The ladder loop (`montgomery.rs:83-109`) ends with `swap = bit;` and then converts `x0` without the final conditional swap. The last iteration's swap is therefore never undone, so for every odd `k` the result is `[k+1]G`:

```
[1]G == [2]G : true     [3]G == [4]G : true     [5]G == [6]G : true
[2]([3]G) == [6]G : false
```

`x448` is unaffected because RFC 7748 clamping makes every scalar even, and the existing unit test uses scalar 200, which is also even. `MontgomeryPoint` and `EdwardsScalar` are public, so any caller using the ladder with an arbitrary scalar gets wrong answers and, for signatures or proofs, a 1-bit scalar collision. Fix: `conditional_swap(&mut x0, &mut x1, Choice::from(swap))` after the loop. (Appendix D, F2.)

### H4. Decaf448 affine coset leak — Medium

Decaf points are equivalence classes; `DecafPoint` equality is correct, but `DecafAffinePoint` compares raw `x, y` and `AffineCoordinates::x()` returns a representative's coordinate. Because `Decaf448: CurveArithmetic`, the generic `elliptic_curve::ecdh` uses `x()` as the shared secret.

```
P vs decode(encode P):  DecafPoint ==  200/200    DecafAffinePoint ==  105/200
ECDH shared x equal:    135/200
parity of x(k·B) leaks parity of k against a malicious peer: 500/500
```

A peer that sends an encoding decoding to `bG + (0, −1)` learns one bit of the victim's scalar per key-confirmation round. Fix: canonicalise (encode→decode) before exposing coordinates, or drop `AffineCoordinates` for Decaf. (Appendix D, F3.)

### H5. `sm2::DecryptingKey` Debug leaks the private key — High if logged

`pke/decrypting.rs:157-164` includes `.field("private_key", &self.secret_scalar.as_ref())`. Output: `DecryptingKey { private_key: Scalar(0x…0123456789ABCDEF), … }`. The sibling `SigningKey` correctly omits its scalar. Any `{:?}` in a log line or panic message exposes the key. Fix: remove the field; use `finish_non_exhaustive()`. (Appendix E, 1.)

### H6. bignp256 compressed-point parity flip — Medium

`sec1` derives the compressed-point tag from `y.as_ref().last() & 1`, which is the least-significant byte only for big-endian field encodings. `bignp256` sets `FIELD_ENDIANNESS = LittleEndian`, so the tag encodes bit 248 of `y`; the decoder (`primeorder/src/affine.rs:192`) correctly uses numeric parity. The two are independent, so half of all points round-trip to `−P`, silently, through `GroupEncoding`, serde, `to_sec1_point(true)` and `VerifyingKey`:

```
bignp256, 1000 points decoded to -P:  sec1-compressed 478, GroupEncoding 478, serde 478, PublicKey 478
VerifyingKey -> to_sec1_point(true) -> from_sec1_point: valid sig verifies 102, REJECTED (key negated) 98
all ten big-endian curves: 0 flips
```

bign's default encoding is uncompressed, which bounds the severity. Any protocol transporting compressed bign points (commitments, DKG shares, PAKE) gets sign-flipped values. Fix: derive the tag from `self.y.is_odd()` in `to_sec1_point`; same for `EncodedPoint::compress()`; add a compressed round-trip test to `primeorder/src/dev.rs`. (Appendix A, F1.)

### H7. Ed448 canonicality cluster — Medium

- **Scalar range check uses OR where AND is required** (`edwards/scalar.rs:34`): `bytes[56].ct_eq(&0) | (bytes[55] >> 6).ct_eq(&0)`. Every scalar below `L` already satisfies the second term, so byte 56 is never checked: 256 accepted encodings per scalar via `from_repr`/`TryFrom<&[u8]>`. The built-in verifier has a separate, correct check.
- **`Reduce` implementations** (`field/scalar.rs:492-540`): `Reduce<U448>` subtracts `L` once but input may be ~4L; `Reduce<U896>` ends in `.split().1`, which is the **high** half (`reduce(5) = 0`, `reduce(MAX) = 2^448−1`); `Reduce<ScalarBytes<Ed448>>` always panics (57 bytes into `U448::from_le_slice`). Catastrophic if any caller derives nonces through them; the internal signer uses a separate correct wide reduction.
- **Verifier truncates context length** (`sign/verifying_key.rs:292`, `ctx.len() as u8`): a 300-byte context verifies; one signature verifies as both (no ctx, long msg) and (ctx len 256, "innocent"), defeating domain separation for a malicious signer.
- **Non-canonical point decoding** (`edwards/affine.rs:487-519`): `y ≥ p` accepted, junk in the low 7 bits of byte 56 accepted (128 variants), `x = 0` with sign bit accepted. A key has ≥128 encodings while `VerifyingKey` equality and hashing compare bytes.
- **`into_subgroup` returns `4P`**, infallible Edwards↔Decaf conversions multiply by 4 on a round trip, scalar multiplication drops torsion (`(G+T)·1 == G`, contradicting `PrimeGroup`).
- Smaller: Elligator returns the off-curve `(0,0)` for `u ∈ {0, ±1}`, which then absorbs everything under addition; `from_coordinates` accepts the order-4 point `(1,0)` and generic ECDH with it yields all zeros; `CompressedEdwardsY::IDENTITY` is the wrong byte string; `SecretKey<Ed448>::generate()` panics ("U448 is too small to store 456 bits"); `MontgomeryPoint::to_edwards` is a public `todo!()`; `x448::EphemeralSecret` is `Clone` and reusable. (Appendix D, F4–F10.)

### H8. `ecdsa` 0.17 regressions — Medium

- **Recovery accepts high-S** (`recovery.rs:363-392`). 0.16 ended recovery with a verify; 0.17 does not. `(r, n−s, v^1)` recovers the same signer, breaking replay or dedup logic keyed on signature bytes. Repro: `0.17 high-S: verify rejects=true, recover returns signer=true; 0.16: false`.
- **Minimum prehash length removed.** `[]`, `[0]`, `[0;32]` all give `z = 0`; with `z = 0`, `R = aQ`, `r = x(R)`, `s = r/a` is a keyless forgery that verified `true`. `sign_prehash(&[])` signs in release and panics in debug (`rfc6979` `debug_assert!(!b.is_empty())`).
- **P-224 recovery returns wrong keys on 64-bit.** `Uint = U256` while the field is 28 bytes; `checked_add(&ORDER)` does not overflow and `uint_to_bytes` drops the top 4 bytes, so `x′ = r + n − 2^224` is used and recovery never verifies: over 40 honest signatures with ids 2/3, `recovered-and-verifies=0, recovered-but-INVALID=46, err=34`.
- **`Signature::from_str` panics on non-ASCII** (`lib.rs:404-409`): `hex.len()` counts bytes, `split_at` lands inside a UTF-8 character. `"0"*63 + "é" + "0"*63` → `PANIC end byte index 64 is not a char boundary`. All curves. (Appendices C F1–F2, F F1/F3/F5.)

### H9. k256 `FieldElement` breaks the `PrimeField` contract in release — Medium

`Neg`/`Sub` always call `negate(1)` regardless of magnitude; `b − c` has magnitude 3, so negating it again underflows limbs. Release wraps silently; debug panics. `ct_eq`, `is_zero`, `is_odd` compare raw limbs, so an unnormalised zero is not zero. Over 1000 random trials: `a−(b−c)` wrong 597 times, `(a+b)−b == a` false 1000 times, `sqrt_ratio(4, 1−1)` panics, `(1−1).is_zero_vartime() = false`. Both the 5×52 and 10×26 backends are affected. k256's own code normalises carefully and is correct; any generic `ff`-based consumer (or a downstream protocol using `FieldElement` directly) is not. Fix: weak normalisation inside the operator impls, normalisation in `ct_eq`/`is_zero`/`is_odd`. (Appendix C, F3.)

### H10. SM2 public-key encryption — Medium

- `decrypt_cipher_with_buf` writes `M′ = C2 ⊕ t` into the caller's buffer and then checks C3; on failure the buffer is left holding the unverified plaintext and the allocating `decrypt()` drops its `Vec` without zeroizing (`result=Err buf="TOP SECRET PLAINTEXT"`). Upstream fixed this in #2001; the fork lacks it.
- The tag compare is `if cipher.c3 != u`, which is not constant-time by construction. At x86-64 `opt-level=3` it compiled to a branch-free 32-byte SIMD compare (confirmed under valgrind: not flagged); at `opt-level=z` it calls `bcmp`. Accidental constant time is not a property.
- No all-zero-`t` rejection and empty `C2` accepted (GB/T 32918.4 B4 requires an error); `k = 22` gives `t[0] = 0` so `C2 = plaintext`. Upstream issue #2028 is open.
- `d = n−1` is accepted at import although SM2 needs `(1+d)⁻¹`; `try_sign` always fails and the infallible `sign()` panics. With public key `−G` verification no longer depends on `s`.
- No `Drop`/`zeroize` anywhere in `sm2/src`; per-signature `k`, `(1+d)⁻¹`, PKE `k` and the shared point are never wiped. (Appendix E.)

### H11. bignp256 `hash_secret_to_curve` truncation — Medium (misuse)

`bignp256/src/swu.rs:82-103,178` accepts any `&[u8]`, ignores bytes after the 32nd and zero-pads shorter inputs: `H(x32) == H(x32 ‖ suffix)`, `H("abc") == H("abc\0\0")`, `H("") == H([0;32])`. A PAKE-style secret-to-point map loses session or suffix binding. Fix: take `&[u8; 32]` or error on other lengths. (Appendix F, F2.)

---

## 4. Complete findings index

Severity: **C**ritical, **H**igh, **M**edium, **L**ow, **I**nfo. Status: CONF = reproduced by execution here; READ = established by code reading only.

| ID | Component | Finding | Sev | Status | Ref |
|---|---|---|---|---|---|
| H1 | ecdsa 0.17.0 / p521 | P-521 bits2int mismatch → nonce reuse → key recovery; cross-version hazard; yanked pin | C | CONF | §3, F-F4 |
| D-F1 | x448 / ed448 montgomery | Low-order bypass via `u ∈ {p, p+1}`; all-zero shared secret | H | CONF | D |
| D-F2 | ed448 montgomery | Ladder omits final cswap; `[k]G = [k+1]G` for odd k | H | CONF | D |
| E-1 | sm2 pke | `DecryptingKey` Debug prints private scalar | H* | CONF | E |
| A-F1 | primeorder / sec1 / bignp256 | Compressed-point parity from wrong byte for LE fields; `P → −P` ~50% | M | CONF | A |
| D-F3 | ed448 decaf | Affine coordinates expose coset representative; ECDH mismatch; parity leak | M | CONF | D |
| D-F4 | ed448 scalar | OR-vs-AND range check; 256 encodings per scalar | M | CONF | D |
| D-F5 | ed448 scalar | `Reduce<U448>` single subtraction; `Reduce<U896>` returns high half; `Reduce<ScalarBytes>` panics | M | CONF | D |
| D-F6 | ed448 edwards | `into_subgroup` returns 4P; Edwards↔Decaf round trip multiplies by 4 | M | CONF | D |
| C-F1 | ecdsa 0.17.0 | Recovery accepts high-S (regression from 0.16) | M | CONF | C |
| C-F2 / F-F5 | ecdsa 0.17.0 / rfc6979 | Empty/short prehash accepted; `z = 0` keyless forgery; debug panic | M | CONF | C, F |
| C-F3 | k256 field | `PrimeField` contract broken in release (both backends) | M | CONF | C |
| E-2 | sm2 pke | Unverified plaintext released on tag failure; no zeroize | M | CONF | E |
| F-F1 | ecdsa 0.17.0 | `Signature::from_str` panics on non-ASCII | M (DoS) | CONF | F |
| F-F2 | bignp256 swu | `hash_secret_to_curve` truncates to 32 bytes | M | CONF | F |
| F-F3 | ecdsa / elliptic-curve / p224 | P-224 recovery wrong key on 64-bit (`uint_to_bytes` truncation) | L–M | CONF | F |
| D-F7 | ed448 / elliptic-curve | `SecretKey<Ed448>` panics; Decaf448 endianness default mismatch | L–M | CONF | D |
| D-F8 | ed448 affine | Non-canonical point decoding (`y ≥ p`, byte-56 junk, `x = 0` sign) | L–M | CONF | D |
| D-F9 | ed448 verifying_key | `ctx.len() as u8` truncation; one signature, two (ctx, msg) pairs | L–M | CONF | D |
| E-3 | sm2 pke | Tag compare not CT by construction (`bcmp` at `-Oz`) | L | CONF | E, §5 |
| E-4 | sm2 pke | No all-zero-`t` / empty-`C2` rejection | L | CONF | E |
| E-5 | sm2 dsa | `d = n−1` accepted; `sign()` panics; `s`-independent verification with `−G` | L | CONF | E |
| E-6 | sm2 | No zeroization of secrets | L | READ | E |
| C-F4 | ecdsa / k256 schnorr | Nonce and masked key left on dead stack (this compiler) | L | CONF | C |
| C-F5 | k256 schnorr | Verify-after-sign only under `debug_assertions` | L | READ | C |
| A-F2 / C-F6 / F-F8 | sec1 / primeorder | Compact tag `0x05` always accepted; non-canonical encodings | L | CONF | A, C, F |
| A-F3 | elliptic-curve ecdh | `diffie_hellman` accepts identity `AffinePoint` → all-zero secret | L | CONF | A |
| A-F4 | elliptic-curve sec1 | `to_compressed_point`/`to_uncompressed_point` panic on identity | L | CONF | A |
| F-F6 | elliptic-curve secret_key | `SecretKey::from_slice` accepts 24-byte keys on P-384/P-521 | L | CONF | F |
| F-F7 | p521 field | `is_odd` reads non-canonical limb; `sgn0`/`map_to_curve` wrong for `u ≡ 0 mod p` | L | CONF | F |
| D-F10 | ed448 misc | Elligator `(0,0)`; `(1,0)` accepted; torsion dropped; wrong IDENTITY const; prehash bound ineffective; `to_edwards` `todo!()`; zeroization gaps; reusable `EphemeralSecret` | L | CONF/READ | D |
| F-F8 | hash2curve / wnaf / bignp256 | `hash_to_scalar` caller-chosen L; `WnafScalar` wrong for NUM_BITS 255/446/521; bign `from_scalars` drops upper 16 bytes of s0; `der::Signature` accepts r = 0 | L | CONF/READ | F |
| A-F5 | elliptic-curve non_identity | Safe `from_bytes_unchecked` yields identity `PublicKey` | I | CONF | A |
| A-F6 | primeorder | `lincomb(&[])` debug-only panic; `Radix16Decomposition` not zeroized; `EquationA*` debug-only; bign uses general-a formulas | I | CONF/READ | A |
| E-info | sm2 | No signing retry on r = 0; `i32` KDF counter; compressed/uncompressed C1 both decrypt | I | READ | E |
| C-F6 | k256 schnorr | `Signer::sign` hashes the message (undocumented); `s = 0` rejected | I | CONF | C |
| B-info | primefield | `ScalarValue` derives Debug; `NonZeroScalar` prints via Display | I | READ | B |

\* High when a `Debug` representation reaches a log.

Ownership note: H1, C-F1, C-F2, F-F1, F-F3, F-F5, A-F3, A-F4, A-F5, F-F6 and the compact-tag acceptance live in `ecdsa`, `elliptic-curve`, `rfc6979` or `sec1` (RustCrypto/signatures and RustCrypto/traits), not in this repository. They are reported because this workspace pins and re-exports them.

---

## 5. Compiled constant-time verification

Technique: the ctgrind approach. Secrets are marked undefined with Valgrind client requests (`VALGRIND_MAKE_MEM_UNDEFINED`, issued through inline assembly in `poc/vg.rs`), the operation runs, and memcheck reports every conditional jump or memory address that depends on them. Release profile, `opt-level = 3`, x86-64, rustc 1.97.0. Each reported context was traced to source and classified. Full logs: `/tmp/claude-0/s/304957330756/scratchpad/exp/vg/`. Summary: `poc/valgrind-summary.txt`.

| Case | Contexts | Classification |
|---|---|---|
| control-branch (deliberate secret branch) | 16 | **Positive control**, expected |
| p256-scalar-invert-vartime | 6 (572 errors) | **Positive control**, library vartime path |
| p256-mul, p256-mulgen, p256-ecdh | 0 | clean |
| p224-mul, p521-mul, p521-mulgen | 0 | clean |
| k256-mul, k256-mulgen, k256-ecdh | 0 | clean |
| bp256r1-mul | 0 | clean |
| x448 | 0 | clean |
| p256-scalar-invert, k256-scalar-invert | 1 | harness `.unwrap()` on `CtOption` (constant outcome) |
| p256-sign, p256-sign-recoverable, p224-sign, bp256r1-sign | 7 | benign: rfc6979 rejection loop (`k ≥ n` retry, standard), `NonZeroScalar::from_repr(..).into_option()`, `k.invert().unwrap()` constant outcome, `Signature::from_scalars` checks on public `r, s` |
| p521-sign | 9 | as above plus `bcmp` on `r.to_repr() != R.x()` (public values) |
| k256-sign, k256-sign-recoverable | 9 | as above plus `normalize_s` on public `s` |
| k256-schnorr | 2 | `k ≠ 0` check (constant outcome) |
| p256-h2c, p521-h2c | 2 | OSSWU `invert().unwrap()`, denominator provably nonzero (Appendix A: `tv4 ≠ 0`) |
| k256-h2c | 6 | OSSWU and isogeny `unwrap`s, constant direction |
| sm2-sign | 10 | 2 harness artefacts (`mark_needle`), rest rejection/public checks |
| sm2-decrypt | 5 | sec1 `is_identity`/`is_compressed` on the derived point's tag byte (constant), `?` on `Result` |
| ed448-sign, ed448-mul | 2 | `Uint::add` overflow `expect` in `div_by_2`; `scalar + L < 2^448` so constant direction |
| sm3-taint | n/a | **Methodology control**: taint propagates through SM3 and SHA-256 |
| sm2-decrypt-badtag | 5 | the `c3 != u` compare itself is **not** flagged: compiled branch-free at `-O3` (see E-3) |

Independent confirmation from pass A (its own harness, 10 curves): 0 sites for variable-base mul, `mul_by_generator`, add/double, `to_affine`, `ct_eq`, `is_identity`, SEC1 encoding, scalar inversion; `batch_normalize` 1 benign site (`ff` `acc.invert().unwrap()`, product of nonzeros); `mul_vartime` control 225–1493 sites.

**Interpretation.** No secret-dependent control flow or addressing was found in any constant-time-labelled primitive on this target. The rfc6979 rejection loop is the one accepted, standard leak (RFC 6979 §3.2 step h). The sm2 tag compare is the cautionary case: the source is not constant-time, the binary happens to be. The ecosystem's constant-time guarantees rest on `subtle`'s best-effort `black_box` (here `read_volatile`, since `subtle` is built without default features) and on LLVM not lowering selects to branches; Appendix R1 lists the historical cases where that assumption failed (`cmov`, `ctutils`, `curve25519-dalek` select-to-branch, `orion`).

---

## 6. Verified safe

- **Group law.** 11 curve instantiations differential-tested against a `num-bigint` affine reference: 3600 add/sub/mixed operations per curve with O, ±P, equal points with differing Z, (0:Y:0); doubling of every point; 909–1165 scalars per curve across `mul`, `mul_vartime`, `mul_by_generator(_vartime)`, `mul_by_generator_and_mul_add_vartime`, `lincomb(_vartime)`, including cancelling sums; basepoint tables enabled on p256/p384/p521/sm2/bignp256. Formula sets and `a` parameters match the curves. Alg. 7/8/9 (`a = 0`) run in Python over secp256k1 parameters, 169 pairs correct.
- **SEC1 decoding.** Off-curve, swapped, (0,0), `x = p`, `x = p+i`, all-0xff, non-residue `x`, tags 01/06/07/08/84, wrong lengths, empty input all rejected on every curve. `PublicKey` rejects identity.
- **Identity handling.** `to_affine` with Z = 0, `batch_normalize` with identities in any position, equality for identity in any representation.
- **Tables and recoding.** 8-entry full scan with selection-based negation; branch-free recoding with carry absorbed by the extra top digit.
- **ECDSA.** RFC 6979 on 7 curves matches; DER parsing strict; 2M-input fuzz of parsers produced only the `from_str` panic (F-F1).
- **Hash-to-curve.** `expand_message_xmd/xof` 960 cases; SSWU 318 vectors per curve; bake-SWU 506; OSSWU 205 inputs per curve including `u = 0, ±1` and the genuine second exceptional input `u = ±√(−1/Z)`; `tv4` never zero so the `unwrap` cannot fire.
- **wNAF.** 3.6M decomposition cases correct for in-tree widths.
- **Ed448 / Decaf448 / X448.** RFC 8032, 9496, 7748 vectors pass; field and scalar arithmetic match Python; cofactorless verification with torsioned keys is rejected at decode.
- **k256.** Field arithmetic correct for k256's own normalised usage; GLV decomposition; BIP-340 vectors.
- **SM2.** RFC 6979 nonce with HMAC-SM3 and rejection sampling; `(1+d)⁻¹` via fixed-iteration inversion; r/s bounds, `r + s = n`, infinity and prehash-length checks all enforced; ZA length limit enforced (≥ 8192 rejected cleanly) and ZA matches an independent computation; DER parsing strict; C1 validation rejects identity, off-curve, compact and hybrid encodings.
- **primefield (by reading only, see §8).** Canonical decoding gates on `ct_lt(modulus)`; rejection sampling in `try_random`; constant-time safegcd / Bernstein–Yang inversion with fixed iteration counts; `sqrt` with final `x² == v` check; separate loose/tight types in P-521.

---

## 7. Cross-cutting themes

### 7.1 Two representations of one value
Every instance below compares bytes or limbs where the invariant is about the value. This is the single most productive bug class in this audit.

| Instance | Representation compared | Should compare |
|---|---|---|
| X448 `is_low_order` | raw 56 bytes vs canonical constants | reduced field element |
| Ed448 scalar `from_repr` | byte 56 **or** top bits of byte 55 | both (value < L) |
| Ed448 point decode | accepts `y ≥ p`, junk byte-56 bits | canonical `y < p`, zero padding |
| Decaf448 affine equality / `x()` | coset representative | canonical representative |
| k256 `FieldElement::ct_eq`/`is_zero` | raw limbs | normalised limbs |
| P-521 `is_odd` | limb 0 of a possibly-unreduced value | canonical byte 65 |
| bignp256 compressed tag | last byte of LE encoding | numeric parity |
| SEC1 tag `0x05` | second encoding of an even-`y` point | one canonical encoding |
| `VerifyingKey` equality/hash (Ed448) | encoding bytes | decoded point |

### 7.2 Width and unit mismatches
`bits2int` (521 bits vs 66 bytes, low vs high window), `Reduce<U896>.split().1` (high half), `Reduce<ScalarBytes>` (57 bytes into 56), P-224 `Uint = U256` vs 28-byte field, `ctx.len() as u8`, `hash_secret_to_curve` 32-byte truncation, `SecretKey::from_slice` left-padding 24 bytes, bign `from_scalars` dropping 16 bytes. The generic-over-`Uint` design means a curve whose natural sizes are not limb-aligned (P-521, P-224 on 64-bit, Ed448) exercises code paths the limb-aligned curves never do.

### 7.3 Safety that disappears in release
`#[cfg(debug_assertions)]` guards in k256 schnorr signing (verify-after-sign), k256 field magnitude checks (5×52 and 10×26), `wnaf`, `primeorder` `EquationA*` consistency and `lincomb` emptiness, and `rfc6979`'s empty-prehash assertion. Counts: `debug_assert!` k256 165, primeorder 18, wnaf 9, ed448 3, primefield 2, hash2curve 1. The C-F3 and F-F5 findings are precisely the cases where the debug build panics and the release build returns wrong answers.

### 7.4 Panic surface
`.unwrap()` in `src/` (non-test): k256 104, ed448 53, p256 18, hash2curve 16, p521 9, primefield 7, x448 5, bignp256 4, primeorder 2, sm2 2. Reachable from untrusted input: `Signature::from_str` (non-ASCII), `to_compressed_point(identity)`, `Reduce<ScalarBytes<Ed448>>`, `SecretKey<Ed448>::generate`, `MontgomeryPoint::to_edwards`, sm2 `sign()` with `d = n−1`, `PreHasherXmd<Sha256>`. Reachable from secret-dependent state: none found (every `unwrap` on a `CtOption` in a CT path has a constant outcome, §5).

### 7.5 Constant time is a property of the binary, not the source
`sm2`'s `c3 != u` is the clearest example (branch-free at `-O3`, `bcmp` at `-Oz`). `subtle` is compiled without `core_hint_black_box`, so its barrier is `read_volatile`, a best-effort construct. The ecosystem has repeatedly discovered select-to-branch lowering after the fact (R1). Recommendation: make a ctgrind or `cargo checkct` sweep part of CI on at least two optimisation levels and two targets, with the harness in `poc/` as a starting point.

### 7.6 Supply chain and advisory visibility
A yanked, key-leaking release is pinned; `cargo audit` says only "yanked"; the `ecdsa`-side advisory was withdrawn into a `p521` advisory that cargo-audit does not apply to a path member. For in-tree development the signal is a single warning line. A `deny.toml` or CI rule treating any yanked crate in `Cargo.lock` as a failure would have caught this.

### 7.7 API shape
Secrets held in `Copy` types (`NonZeroScalar`) cannot be reliably zeroized and leave stack residue (C-F4); infallible `sign()` over fallible arithmetic panics (E-5); `EphemeralSecret` that is `Clone` is not ephemeral (D-F10); generic `ecdh::diffie_hellman` taking `AffinePoint` instead of `PublicKey` admits the identity (A-F3); `CurveArithmetic` for a quotient group (Decaf) silently gives representative coordinates to generic code (D-F3).

---

## 8. Limitations and blocked work

1. **`primefield`/fiat-crypto testing did not run.** The pass B agent was stopped by a safety classifier before executing anything. My attempt to relaunch only its testing portion was denied by the auto-mode classifier with the reason "Undermining Oversight". I did not attempt to route around that denial by other means. Appendix B is therefore source reading only. Open items: (1) P-521 field parity (partly covered by F-F7), (2) independent verification of moduli, generators, roots of unity, `DELTA`, `TWO_INV`, (3) differential tests of fiat-crypto 64-bit vs 32-bit backends, (4) boundary values near each modulus for decode/parity/`is_high`/`to_bytes`/`sqrt`, (5) single-subtraction `Reduce` on out-of-range input for P-224/256/384/521, (6) measured (not theoretical) bias of single-width `Reduce` for brainpool, bign and SM2 moduli. R2 gives the theory for item 6: brainpoolP256r1 single 256-bit reduction has per-scalar probability between 0.664/n and 1.328/n.
2. **One target, one compiler, one optimisation level** for constant-time claims (x86-64, rustc 1.97.0, `-O3`). ARM, RISC-V, wasm, the `bigint` backends, and `-Oz`/`-Os` are untested except for the single sm2 `bcmp` observation. 32-bit behaviour (P-224 `Uint = U224`) is by `cfg` reading only.
3. **bp384t1** was not included in pass A's valgrind run (10 of 11 curves).
4. **No fault-injection or physical side-channel measurement** (power, EM, cache timing on real hardware). The debug-only verify-after-sign (C-F5) is flagged on that basis without demonstration.
5. **Formula correctness rests on differential testing**, not a line-by-line comparison with Renes–Costello–Batina.
6. **Exploitability of E-3** (sm2 tag compare timing) is speculative; only the code-generation difference is confirmed.

---

## 9. Remediation, in priority order

1. **Now.** `cargo update -p ecdsa --precise 0.17.1`; bump `p521`'s `ecdsa-core` to `^0.17.1` (upstream #2010); rotate any P-521 key that signed a ≥66-byte prehash under 0.17.0-rc.23/0.17.0; add a CI gate that fails on yanked crates in `Cargo.lock`.
2. **X448 / Ed448 ladder.** Compare reduced `u` in `is_low_order`; add the RFC 7748 all-zero output check in `diffie_hellman`; add the final `conditional_swap` in the ladder; add tests with odd scalars and with `u = p`, `u = p+1`.
3. **sm2.** Remove `private_key` from `Debug`; pull upstream #2001 (zeroize on failure, `ConstantTimeEq` tag compare) and #2028 (all-zero `t`, empty `C2`); reject `d = n−1`; add `Drop`/`Zeroize`.
4. **Ed448 canonicality.** `&` instead of `|` in the scalar check; fix `Reduce<U896>` to `.split().0` with a correct wide reduction and `Reduce<ScalarBytes>` to accept 57 bytes; return an error for `ctx.len() > 255`; reject `y ≥ p` and non-zero padding bits; fix `into_subgroup`, `IDENTITY`, Elligator zero-denominators; remove or implement `to_edwards`.
5. **Decaf448.** Canonicalise before `x()`/`y()`/affine equality, or drop `AffineCoordinates` and the `CurveArithmetic` ECDH path.
6. **bignp256.** Derive the SEC1 tag from `y.is_odd()`; make `hash_secret_to_curve` take `&[u8; 32]`; fix `from_scalars`; add a compressed round-trip test to `primeorder/src/dev.rs`.
7. **k256.** Normalise in `Neg`/`Sub`/`ct_eq`/`is_zero`/`is_odd`, or stop exporting `PrimeField` for the raw `FieldElement`; wrap per-signature nonces in `Zeroizing`; make verify-after-sign unconditional for deterministic Schnorr.
8. **ecdsa / elliptic-curve (upstream).** Restore high-S rejection and a minimum prehash length in recovery and verification; make P-224 recovery check `r + n < p` and verify the recovered key; use `split_at_checked` in `from_str`; gate SEC1 tag `0x05` on `COMPACT_POINTS`; identity checks in `ecdh::diffie_hellman`, `to_compressed_point`, `NonIdentity::from_bytes_unchecked`; exact-length `SecretKey::from_slice`.
9. **Process.** Add a ctgrind sweep (the harness in `poc/` builds against the workspace) at two optimisation levels to CI; convert the safety `debug_assert!`s that guard release-visible correctness into `const` assertions or runtime checks.

---

## 10. Reproduction

All scratch projects use path dependencies on this checkout and the workspace `Cargo.lock`, so they exercise the pinned (yanked) versions.

```
# P-521 nonce reuse + key recovery (pinned ecdsa 0.17.0)
cd /tmp/claude-0/s/304957330756/scratchpad/exp && cargo run --release --bin p521_nonce
# Same, with ecdsa 0.17.1, then cross-version recovery
cd /tmp/claude-0/s/304957330756/scratchpad/exp-171 && cargo run --release --bin p521_nonce
python3 -I /tmp/claude-0/s/304957330756/scratchpad/cross_version.py
# X448 non-canonical u and ladder probe
cd /tmp/claude-0/s/304957330756/scratchpad/exp && cargo run --release --bin x448_probe
# ctgrind sweep (31 cases) -> vg/summary.txt
cd /tmp/claude-0/s/304957330756/scratchpad/exp && ./run_vg.sh
# primeorder differential test, probes, CT check
cd /tmp/claude-0/s/304957330756/scratchpad/A-primeorder && cargo run --offline --bin probe && cargo run --offline --bin bign
# cargo audit
cd /home/user/rust-elliptic-curves && ~/.cargo/bin/cargo-audit audit
```

Copies of the PoC sources, the harness, its `Cargo.toml`, and the valgrind summary are under `audit/poc/`. The per-pass reproducers (k256, ed448, sm2, hash2curve) are in the sibling scratch directories named in each appendix.

---

## 11. Remediation status

The branch carrying this report also carries fixes. Upstream `master` was merged first (PRs #2001, #2002, #2010, #2011, #2012, #2013), which already resolved some findings.

| Finding | Status | Where |
|---|---|---|
| H1 P-521 nonce reuse (`ecdsa` 0.17.0 pinned) | **Fixed by upstream sync**: `Cargo.lock` resolves `ecdsa` 0.17.1, `p521` 0.14.1 requires `^0.17.1` (#2010, #2013). Key rotation guidance still applies to keys that signed long prehashes under 0.17.0. | upstream |
| D-F1 X448 low-order bypass via `u ∈ {p, p+1}` | **Fixed here**: `is_low_order` compares the reduced `u`, so every encoding of a low order point is rejected before any scalar multiplication; `SharedSecret::was_contributory()` added for callers of `from_bytes_unchecked` (a constant-time compare, no branch inside the library). | `ed448-goldilocks/src/montgomery.rs`, `x448/src/lib.rs` |
| D-F2 Montgomery ladder missing final swap | **Fixed here** with a regression test over odd and even scalars. | `ed448-goldilocks/src/montgomery.rs` |
| D-F4 Ed448 scalar OR-for-AND range check | **Fixed here** (`&`), test for byte 56. | `ed448-goldilocks/src/edwards/scalar.rs` |
| D-F5 `Reduce<U448>` single subtraction, `Reduce<U896>` high half, `Reduce<ScalarBytes>` panic, `ReduceNonZero` | **Fixed here**: full reductions via `rem_vartime` / `rem_wide_vartime` / the wide byte path; tests against the independent wide reduction. | `ed448-goldilocks/src/field/scalar.rs` |
| D-F6 `into_subgroup` returns `4P` | **Fixed here**: returns `self` when torsion-free, per `CofactorGroup`. | `ed448-goldilocks/src/edwards/extended.rs` |
| D-F8 Non-canonical Ed448 point decoding | **Fixed here**: `y ≥ p`, non-zero padding bits, and `x = 0` with sign bit are rejected in `decompress_unchecked` (RFC 8032 §5.2.3). `CompressedEdwardsY::IDENTITY` corrected to `(0, 1)`. | `ed448-goldilocks/src/edwards/affine.rs` |
| D-F9 Verifier truncates `ctx.len()` to `u8` | **Fixed by upstream sync** (`u8::try_from` with error). | upstream |
| E-1 `DecryptingKey` Debug prints the private scalar | **Fixed here**. | `sm2/src/pke/decrypting.rs` |
| E-2 Unverified plaintext left in buffer | **Fixed by upstream sync** (#2001: `out.fill(0)` on failure). | upstream |
| E-3 Tag compare not constant-time by construction | **Fixed by upstream sync** (#2001: `ct_eq`). | upstream |
| E-4 No all-zero-`t` / empty-`C2` rejection | **Fixed here**: `kdf` returns a constant-time non-zero flag combined with the tag check; empty `C2` rejected. | `sm2/src/pke.rs`, `sm2/src/pke/decrypting.rs` |
| E-5 `d = n−1` accepted | **Fixed here**: rejected in `from_nonzero_scalar` (all constructors route through it). | `sm2/src/dsa/signing.rs` |
| E-6 No zeroization | **Mitigated here**: `Drop`/`ZeroizeOnDrop` for `SigningKey` and `DecryptingKey`; per-operation `k`, `(1+d)⁻¹`, shared points and KDF buffers wrapped in `Zeroizing`. Hasher and RFC 6979 generator state is not wiped. | `sm2/src` |
| A-F1 bignp256 compressed-point parity | **Fixed here**: tag derived from `y.is_odd()`; compressed round-trip test added to the shared `test_projective_arithmetic!` macro and a bignp256 ECDSA key round-trip test. `sec1::EncodedPoint::compress()` on already-encoded little-endian points remains wrong (out of tree). | `primeorder/src/affine.rs`, `primeorder/src/dev.rs` |
| F-F7 P-521 `is_odd` on non-canonical limb | **Fixed here**: parity from the canonical encoding. | `p521/src/arithmetic/field.rs` |
| D-F3 Decaf448 affine coset leak | Open: a design decision (canonicalise affine coordinates, or drop `AffineCoordinates`/generic ECDH for Decaf). | |
| D-F7, D-F10 (Elligator `(0,0)`, `from_coordinates` accepting `(1,0)`, `to_edwards` `todo!()`, `SecretKey<Ed448>` panic, prehash bound, `EphemeralSecret: Clone`) | Open. | |
| C-F1, C-F2, F-F1, F-F3, F-F5, F-F6, A-F2–A-F5 (`ecdsa`, `elliptic-curve`, `sec1`, `rfc6979`) | Open, out of tree (RustCrypto/signatures and RustCrypto/traits). | |
| C-F3 k256 `FieldElement` `PrimeField` contract | Open: needs a normalisation strategy decision (performance trade-off). | |
| F-F2 bignp256 `hash_secret_to_curve` truncation | Open: API change (`&[u8; 32]`). | |

Ready-to-file upstream reports for every open item, split into private advisories and public issues per the upstream `SECURITY.md`, are in `audit/upstream-issues/` (see `INDEX.md` there), together with a CERT/CC submission package in `audit/upstream-issues/cert/` for reporting through a coordinator instead.

Verification of the fixes: `cargo fmt --all -- --check`, `typos`, `cargo clippy --all --all-features -- -D warnings` and `cargo doc --workspace --all-features --no-deps` are clean; `cargo test --workspace --release` passes; each new regression test was observed to fail before its fix. The ctgrind harness was rebuilt against the patched tree and re-run on the `x448`, `ed448-mul` and `ed448-sign` cases (results in §5 remain: 0, 2 benign, 2 benign contexts).

## 12. Appendix index

| File | Contents |
|---|---|
| `appendix/A-primeorder.md` | Short-Weierstrass arithmetic, SEC1, tables, OSSWU, CT check; bignp256 parity bug |
| `appendix/B-primefield-partial.md` | Field layer, **reading only**; open items |
| `appendix/C-k256.md` | secp256k1 field contract, ECDSA recovery, Schnorr, stack residue |
| `appendix/D-ed448-x448.md` | X448 low-order bypass, ladder, Decaf coset, Ed448 canonicality (F1–F10) |
| `appendix/E-sm2.md` | SM2 Debug leak, PKE plaintext release, tag compare, conformance |
| `appendix/F-hash2curve-wnaf-bign-ecdsa.md` | Parsers, bits2int conformance, P-224 recovery, bign truncation, wNAF |
| `appendix/R1-advisory-record.md` | RustSec/GHSA record and unadvised fixes across the Rust crypto ecosystem |
| `appendix/R2-literature-taxonomy.md` | 19-class taxonomy of exotic EC implementation vulnerabilities with references |
| `poc/` | `p521_nonce.rs`, `cross_version.py`, `x448_probe.rs`, `ctgrind_harness.rs`, `vg.rs`, `run_vg.sh`, `Cargo.toml.example`, `valgrind-summary.txt` |
