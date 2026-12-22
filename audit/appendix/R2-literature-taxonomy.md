# Exotic EC / public-key implementation vulnerability classes: taxonomy for auditing Rust curve libraries (compiled 2026-12-22)

## 0. Two behaviours reproduced while researching (check these first)

Both were run against the checkout at /home/user/rust-elliptic-curves (HEAD fcdc2af) using a scratch crate outside the repository (no repo changes). Upstream issue trackers were NOT checked for prior reports.

**A. `x448` checked API accepts non-canonical low-order public keys.** `is_low_order()` compares raw bytes with the canonical u = 0, 1, p-1 only (ed448-goldilocks/src/montgomery.rs:138). u = p and u = p+1 pass `PublicKey::from_bytes`, and `x448()` returns `Some([0; 56])`. `diffie_hellman` has no output check. RFC 7748 requires accepting non-canonical u and reducing it, so the fix is a check after reduction or an all-zero output check.

**B. `MontgomeryPoint * EdwardsScalar` returns [k+1]P for odd k.** The ladder (montgomery.rs:83-109) has no final conditional swap after the loop. `GENERATOR * 1` equals `GENERATOR * 2`; same for k = 3, 5. Clamped X448 scalars are even, so `x448` DH is not affected; direct users of the public `ed448-goldilocks` type are.

## Classes
Format: M = mechanism, V = what makes a library vulnerable, T = test/audit, R = references (numbers refer to the list at the end).

### 1. Incomplete addition and exceptional points
M: Chord-and-tangent formulas fail for P = Q, P = -Q or the identity; projective versions then emit garbage such as (0:0:0). Izu-Takagi show that projective formulas also have "non-standard" exceptional points an attacker can aim at, leaking scalar bits; they find this infeasible for prime-order curves with standard addition [1]. Renes-Costello-Batina (RCB) formulas are complete for every short Weierstrass curve of odd order (char not 2 or 3); with even cofactor the exceptional pairs are those where P - Q has order 2 [2][3] (the order-2 statement is from background knowledge of the paper's theorem; its PDF was not re-read).
V: Hand-written mixed or doubling-free addition inside windowed/wNAF/multiscalar code; affine inputs that cannot encode the identity; off-curve inputs (RCB's theorem says nothing about them); equality by cross-multiplication, for which (0:0:0) equals every point.
T: Differential-test add/double/mixed-add/mul against an affine bignum model on (P,P), (P,-P), (P,O), (O,O), (O, affine identity), and scalars 0, 1, 2, n-2, n-1, plus scalars whose last window makes accumulator = plus or minus table entry (proof style: Bos et al. [4]). Assert no output has Z = 0 and Y = 0. Check every `conditional_select` on the affine identity in mixed addition. All `primeorder` curves have cofactor 1, so RCB covers them given validated inputs. For Edwards: completeness needs a square and d non-square. Ed448 (a=1, d=-39081) qualifies. ed448-goldilocks' internal twisted curve (a=-1, d=-39082, p = 3 mod 4) does NOT meet that criterion (-1 is non-square, -39082 is square; computed here); it relies on inputs staying in the isogeny image. Test every constructor path into `twedwards` with all torsion points.

### 2. Invalid-curve attacks
M: Affine add/double formulas never use b, so a point off the curve is silently processed on y^2 = x^3 + ax + b', which can have small-order subgroups; each query leaks d mod r and CRT rebuilds d [5][6]. RCB formulas do use b, but that does not make off-curve input safe: validate anyway. Edwards and other models have the analogue through degenerate curves [9].
V: Any path constructing a point without checking the equation: SEC1 uncompressed or hybrid, `from_affine_coordinates`, serde, PKCS#8/SPKI, unchecked constructors, FFI. Practical against TLS-ECDH [7]; Bouncy Castle before 1.51 (CVE-2015-7940) [8]; Bluetooth pairing, where only x was authenticated (CVE-2018-5383) [10].
T: Feed (x, y+1), (x, 0), (0, 0), y swapped between two valid points, x or y >= p, and a point valid for a sibling curve (brainpool r1 vs t1) into every decoder; all must reject. Grep for `unchecked` and `pub` struct fields. Check that compressed decoding verifies the square root (y^2 == rhs).

### 3. Twist attacks on x-only ladders
M: An x-only ladder accepts any u; if u^3 + Au^2 + u is non-square the computation runs on the quadratic twist. Weak twist order then leaks the scalar, and with faults (one or two) an x-only ladder on an ordinary curve can be pushed to the twist [11].
V: x-only ECDH or co-Z/Brier-Joye ladders on curves that are not twist-secure; no Legendre check before the ladder. Curve448 was chosen with curve and twist order both 4 times a prime [12][13], so X448 is safe by design apart from cofactor bits.
T: For each x-only API confirm which curve it serves; send twist points; compare with RFC 7748 vectors and a bignum ladder using the unreduced clamped integer. Reducing a clamped scalar mod q would destroy divisibility by 4 (x448 uses `from_uint_unchecked`, which keeps it; verify nothing else reduces).

### 4. Small subgroups, cofactors and EdDSA validation
M: With cofactor h > 1 a low-order component reveals the secret mod h, or makes outputs independent of it [14][15]. In signatures, cofactored ([h]SB = [h]R + [hk]A) and cofactorless equations disagree on mixed-order A/R, so batch and single verification or two implementations split [16][17][18]. Monero's key images were not checked for [l]I = O, allowing up to 8 spends of one output [19]; the later "burning bug" was a different wallet-logic flaw around repeated one-time keys [20].
V: No torsion check on identifiers/nullifiers; identity or low-order A accepted; non-canonical A/R accepted; S not checked < L; batch equation differing from single. RFC 8032 explicitly permits either equation [21]. RFC 7748 makes the all-zero X25519/X448 check optional and says protocols must not assume contributory behaviour [22]; libsodium returns -1 on all-zero output [23]. Matrix vodozemac was reported in 2026 to omit the check; Matrix confirmed the omission and disputed the impact [24][25].
T: Run ed25519-speccheck's 12 cases [26] and write Ed448 analogues (4 torsion points; mixed-order A and R; S + L; non-canonical y). For DH send u = 0, 1, p-1, p, p+1 (see 0A). Ed448 verify in this repo decompresses A and R with a torsion-free check, rejects identity, and uses the cofactorless equation: confirm with vectors.
Ed448/Curve448 maps [22] (4-isogenies, not birational): from curve448 (u,v) to edwards448: x = 4v(u^2-1)/(u^4-2u^2+4v^2+1), y = -(u^5-2u^3-4uv^2+u)/(u^5-2u^2v^2-2u^3-2v^2+u). Reverse: u = y^2/x^2, v = (2-x^2-y^2)y/x^3. Computed here: Mont->Ed->Mont = [4]P; the RFC edwards448 base point maps to u = 5; the Montgomery base point maps to [4] times the Edwards base point. A separate birational map with sqrt(156324) goes to a different Edwards curve (d = 39082/39081). Audit: identity and 2-torsion (division by zero, inv0 behaviour) and any missing factor of 4 in conversions.

### 5. Projective-coordinate leakage
M: (X:Y:Z) is not unique; Z depends on the path the ladder took, so revealing Z (or anything non-normalised) leaks scalar bits [27]. The same leak arises through a variable-time inversion of Z; this gave ECDSA key recovery in real libraries [28].
V: Serialising, hashing, Debug-printing or comparing internal representatives; binary-GCD inversion of Z; unrandomised projective output crossing a trust boundary.
T: Grep for derives of `Debug`, `Hash`, serde on projective types. Confirm equality and encoding normalise, and that Z inversion on secret paths is Fermat or safegcd. Test that equal points with different Z compare, hash and encode identically.

### 6. ZVP / refined power analysis
M: Points with a zero coordinate (Goubin) keep that zero under projective randomisation [29]; Akishita-Takagi find points where an intermediate register becomes zero [30]. A chosen-input attacker tests a scalar-bit guess by detecting the zero in power/EM.
V: Curves with x = 0 or y = 0 points or points that zero formula terms; secret scalar used on attacker points without scalar blinding.
T: Completeness does not help: RCB removes branches, not data-dependent power [2]. Check for points (0, sqrt(b)) (exist when b is square), measure or document that only scalar blinding/splitting mitigates. Treat as a physical-access, out-of-threat-model item unless embedded targets are claimed.

### 7. Nonce leakage and lattice / Fourier HNP attacks
M: Each signature gives a linear relation s k = z + r d mod n; knowledge or bias of a few bits of k across many signatures turns key recovery into the Hidden Number Problem [31][32][33], solved by lattices or Bleichenbacher's Fourier method.
V: Variable-length scalar loops; truncation/modular reduction bias; "did it wrap?" conditional additions in s = k^-1(z + rd) [34]; early-exit zero/range checks over nonce bytes; nonce reuse.
Practical thresholds (256-bit unless noted):
- Nonce bit-length timing: about 500 signatures (simulated), 1,200 (library), 2,100 (smartcard) [35].
- TPM-FAIL: about 1,300 (Intel fTPM), under 40,000 (STMicro) [36]; later reduced to roughly 900 in Minerva's re-analysis.
- Wrap-around leak in modular add: a few thousand signatures [34].
- Lattice limit was around 3-bit leakage for 256-bit (2-bit for 160-bit) [37]; sieving with predicate reports 2-bit on 256-bit [38]; 1-bit lattice records are at 160 bits [39]. See also [40].
- Less than 1 bit of MSB leakage broke sect163r1 and P-192 with Fourier analysis (very many signatures) [41].
- Information floor: at least 256/l signatures for l known bits (32 for l = 8); real attacks need more.
- Biased nonces found in the wild [42]; same HNP applies to DH shared-secret MSBs (Raccoon) [43].
T: dudect keyed on nonce leading-zero count; audit nonce generation, `is_zero`, range checks, scalar recoding, inversion and s computation for early exit. A 2026 example of the early-exit zero check: RUSTSEC-2026-0625 (libcrux P-256) [44].

### 8. Deterministic nonces: faults, side channels, derivation mismatches
M: With deterministic signing, a fault in one of two signings of the same message yields two equations sharing a nonce (or EdDSA R with a different k), revealing the key [45][46][47]; SHA-512 DPA on the secret prefix also works [48]. Hedging (extra randomness in the derivation) defeats some but not all fault types [49][50][51].
V: Purely deterministic signing on fault-exposed hardware; no verify-after-sign; EdDSA APIs taking a public key independently of the secret, which gives two S values with one R (ed25519-dalek RUSTSEC-2022-0093) [52]. Derivation that truncates the input differently from the signing equation: p521 RUSTSEC-2026-0662, where long prehashes could force one nonce for two different message scalars [53].
T: Property: for prehashes of length 0..2*field size, differing in any position, (nonce, z) must satisfy z1 != z2 implies k1 != k2. Compare bits2int/bits2octets with RFC 6979 for P-521 and other non-byte-aligned or hash-shorter-than-order combinations. Check that no public API accepts a separate public key. Check `k'` hedging (RFC 6979 3.6) is available.

### 9. Hash-to-curve exceptional cases and bias
M: RFC 9380 maps divide by expressions that vanish for special u: SSWU when Z^2u^4 + Zu^2 = 0 (includes u = 0; set x1 = B/(ZA)); Elligator 2 when 1 + Zu^2 = 0 (set x1 = -J/K), possible only for q = 3 mod 4, as for Curve448 with Z = -1, i.e. u = plus or minus 1. `inv0(0) = 0`; `sgn0` is parity of the canonical value; L = ceil((ceil(log2 p) + k)/8) bounds bias by 2^-k [54]. The only verified erratum of RFC 9380 is editorial [55].
V: Exceptional branch missing or variable-time (Dragonblood-style password leakage [56]); sgn0 on Montgomery form; wrong Z; short L; NU map used where RO is required; dropped cofactor clearing; isogeny map (secp256k1) not handling kernel points.
T: Unit-test map_to_curve directly at u = 0, 1, -1, p-1, and every root of the exceptional polynomial; confirm output is on curve, sign matches, isogeny outputs identity where required. Run all RFC vectors. Test DST longer than 255 bytes and zero-length, and output-length limits. For ed448: h_eff = 4, L = 84, k = 224 [54].

### 10. Encodings and malleability
M: ECDSA (r, s) and (r, n-s) both verify; lenient DER admits many encodings of one signature [57][58]. EdDSA malleability arises from S >= L and non-canonical R/A [16]. Recovery: R.x = r or r + n (the latter only if r + n < p); on secp256k1 p - n is about 2^128.4, so the branch is essentially never hit by random data and often untested [59]. Missing r,s != 0 checks gave Java's "psychic signatures" (CVE-2022-21449) [60]; accepting explicit curve parameters gave CurveBall (CVE-2020-0601) [61].
V: Accepting x >= p with silent reduction; ignoring the SEC1 parity byte; hybrid or compact forms; trailing bytes; non-minimal DER integers; no low-S policy where consensus needs it.
T: Round-trip property decode(b) ok implies encode(decode(b)) == b. Negative corpus: r,s in {0, n, n+1}, high-S, BER lengths, leading zeros, x = p + small x0, identity encodings, Ed448 57th byte with spare bits set, "-0" (x = 0 with sign bit). Recovery: construct signatures with R.x >= n (choose R first, then derive the public key) for ids 2 and 3.

### 11. Fault attacks
M: A flipped bit moves a point to a weak curve [62], or changes a sign so the faulty result stays on the curve and passes validation [63]. Software-only injection exists through undervolting (Plundervolt [64]; VoltPillager, hardware SVID [65]) and Rowhammer [46][66].
V: No output validation, single-bit `Choice`/bool decisions in verify and validation, cached public key never re-checked.
T: Check for verify-after-sign (note FAULT+PROBE's safe-error attack works even against it [66]), on-curve check of results before output, and fail-closed comparisons. Inject faults with an emulator (e.g. instruction skip) over verify and sign.

### 12. Compiler-induced constant-time violations
M: Constant time is not a C/Rust/LLVM semantic property; optimisers may turn mask arithmetic or select into branches, and upgrades can reintroduce leaks [67][68][69]. Developers know this but seldom verify binaries [70].
V: Masks derived from bool without an optimisation barrier; `const fn` arithmetic that cannot use asm; u64/u128 helpers on 32-bit targets; division on secrets; LTO/opt-level variations. Rust cases: curve25519-dalek RUSTSEC-2024-0344 (LLVM inserted `jns` in Scalar sub; fixed with a volatile read) [71]; 2026: ctutils RUSTSEC-2026-0385 and crypto-bigint RUSTSEC-2026-0387 (subtraction, zero counting, division, Montgomery multiplication; upgrade to 0.7.9+) [72][73]; ML-DSA division RUSTSEC-2025-0144 [74]. `subtle` relies on a best-effort barrier; `cmov` uses asm. LLVM `__builtin_ct_select` work exists; no stable Rust equivalent was found [75].
T: BINSEC / cargo checkct [76], ctgrind-style Valgrind secret tainting [77], dudect [78], and disassembly grep for conditional branches and div, across x86_64, i686, thumbv6m/v7m, aarch64, riscv32, wasm32, opt-level 0/s/z/3. This checkout locks crypto-bigint 0.7.11 and ctutils 0.4.8 (past the fixes), but manifests allow crypto-bigint 0.7.5: raise the minimum. Related formal work: Spectre-aware constant time [79], CT-Wasm [80].

### 13. Microarchitectural attacks on "constant-time" code
M: Data-dependent frequency turns power into timing (Hertzbleed [81]); data memory-dependent prefetchers dereference data that looks like pointers (Augury, GoFetch: OpenSSL DH, Go RSA, Kyber, Dilithium) [82][83]; speculation runs branches or loads the source never takes [79][84]; Apple load address/value predictors (SLAP, FLOP) [85][86].
V: Secret-dependent data values that look like addresses; chosen inputs that steer intermediates; secrets adjacent to speculatively reachable reads; no DIT/DOIT. DIT does not disable the DMP on M1/M2 [83].
T: Not testable by source review alone. Document threat model; check whether the library sets or exposes DIT (aarch64) / DOITM (needs OS); prefer scalar/point blinding where the attacker picks inputs; review bounds checks and secret-adjacent loads for Spectre-v1.

### 14. Montgomery final subtraction, carries, and inversion
M: A conditional final subtraction happens with input-dependent probability [87][88]; chosen inputs turn it into key bits. Marvin shows RSA padding/decryption timing remains exploitable; the `rsa` crate advisory RUSTSEC-2023-0071 is the Rust case [89][90]. A related "bug attack" class exploits rare carry-propagation errors with crafted points: OpenSSL 0.9.8g (633 queries, P-256) [91] and Go P-256 CVE-2017-8932 [92]. safegcd is constant time only with a proven iteration bound [93][94][95]; Pornin's binary GCD is an alternative whose original proof was later found flawed [96][97].
V: Hand-written reduction/carry code (especially special primes and lazy bounds), non-fiat-crypto backends, asm, too few divsteps.
T: Limb-boundary differential fuzzing (limbs 0, 1, 2^k-1, values near p and 2p) against num-bigint for every field and scalar op on every backend, including unreduced inputs allowed by internal magnitude bounds (k256). Inspect asm of final subtraction. Invert 0, 1, p-1 and check `CtOption`.

### 15. Zeroization
M: A Rust move is a memcpy that does not clear the source; `Copy` types, temporaries, register spills and compiler copies escape `Drop`. `zeroize` guarantees only that its own writes are not elided, and its docs warn about moves and spills [98].
V: Secret scalars as `Copy` types; `to_repr`/`to_bytes` temporaries; nonce, k^-1, blinding values, hash states and lookup results not wiped; missing `ZeroizeOnDrop`.
T: List every secret-bearing type and local; compile-time assert `ZeroizeOnDrop` where claimed; after signing, scan stack and heap under Miri/Valgrind/core dump for nonce and key patterns. Treat as best-effort hardening, not a formal guarantee (no formal end-to-end guarantee was found).

### 16. Scalar sampling bias
M: Reducing N uniform bits mod n gives statistical distance r(n-r)/(nN), r = N mod n, which is at most n/(4N). For n close to 2^256, one reduction is nearly harmless; for brainpool-like n it is not.
Computed for brainpoolP256r1 (n/2^256 = 0.664): 256 bits mod n: values below 2^256 - n are twice as likely (max probability 1.328/n, min 0.664/n), distance 0.166 (2^-2.6). 320 bits: 2^-66.9. 384 bits: 2^-130.7. 512 bits: 2^-260.6. Rejection sampling: exact, acceptance 0.664 per draw. Masking without rejection does not remove bias. The RFC 9380 bound follows because N >= 2^(log2 n + k) makes n/(4N) < 2^-k [54].
V: `reduce_bytes` of field-width input used for nonces/keys on brainpool, bign, or any curve with n far from a power of two; P-521 top-bit handling. A bias of this size is exploitable by HNP (class 7).
T: Audit `random`, `Generate`, `Reduce`, nonce generators; check rejection loops compare against n and do not wrap with a subtraction; chi-square on top bits with 10^6 samples.

### 17. Panics, overflow and DoS
M: Slicing, `split_at`, `unwrap` and arithmetic overflow on attacker bytes abort the thread or device; release builds without overflow checks instead wrap silently, turning a panic into wrong math.
V: Length arithmetic in DER/SEC1/PKE parsers. Case: sm2 0.14 pre-releases, unchecked `split_at` in decrypt (CVE-2026-22700; related CVE-2026-22699) [99].
T: cargo-fuzz every `TryFrom<&[u8]>`, `from_der`, `decrypt`, hash-to-curve entry; Kani proofs for length arithmetic; run tests with overflow-checks on; enable clippy `indexing_slicing` and `arithmetic_side_effects` on parsers.

### 18. ECDH edge cases
M: Identity input or output, all-zero x-only output, and x = 0 shared secrets are attacker-predictable or reveal bad validation; raw x-coordinates are not uniform keys; ECDH binds neither public key, so several public keys give the same secret [22].
V: `diffie_hellman` infallible on unchecked types; public unchecked constructors (x448 `from_bytes_unchecked` feeds `diffie_hellman`); no `was_contributory`; API that hands out raw secret without KDF. Note a legitimate x = 0 point on a prime-order Weierstrass curve is valid, do not confuse it with identity (encodings using all zeros for identity can collide).
T: Feed identity in every encoding, low-order and twist points; assert errors or explicit contributory flag; check docs steer to HKDF with both public keys.

### 19. Additional exotic classes found
- **Static-DH oracle** (Brown-Gallant): with a raw d*Q oracle and suitable divisors of n-1 (or n+1), d can be recovered in far less than sqrt(n) work, as low as about n^(1/3) with about n^(1/3) queries [100]. T: note raw scalar-mult APIs exposed with long-term keys.
- **Protocol models that assume prime order**: small-subgroup behaviour breaks otherwise proven protocols [101].
- **Batch verification soundness**: needs unpredictable random coefficients and a cofactor-consistent equation [102][103]. T: submit paired errors that cancel; compare with single verify.
- **Prime-order abstractions (Ristretto/Decaf448)**: encoding and equality must be on cosets [104]. T: all coset representatives encode identically; invalid encodings reject.
- **Endomorphism/recoding correctness** (GLV in k256, wNAF, odd-digit tricks, ladder final swaps as in 0B): test k in {0,1,2,3,n-1,n-2,lambda,lambda+-1, all-ones windows} against a naive ladder on every multiplication entry point, including vartime and lincomb.

## Suggested audit order
1) Finding 0A/0B and siblings (every scalar-mul entry point differential test). 2) Decoder validation matrix (2, 10, 18). 3) Nonce and sampling paths (7, 8, 16). 4) Binary-level constant-time checks on small targets (12). 5) Fuzzing (14, 17).

## Verification notes
Citations were checked by web search, publisher/Crossref/ePrint/RFC/OSV lookups; many papers were checked at abstract or metadata level only, so figures should be re-read in the paper before being quoted externally. UNVERIFIED items are marked in the list.

## References
[1] Izu, Takagi. Exceptional procedure attack on elliptic curve cryptosystems. PKC 2003. https://www.iacr.org/archive/pkc2003/25670224/25670224.pdf
[2] Renes, Costello, Batina. Complete addition formulas for prime order elliptic curves. EUROCRYPT 2016. https://eprint.iacr.org/2015/1060
[3] Pornin. A prime-order group with complete formulas from even-order elliptic curves. IACR CiC 1(1). https://cic.iacr.org/p/1/1/10
[4] Bos, Costello, Longa, Naehrig. Selecting elliptic curves for cryptography. J. Cryptographic Engineering; ePrint 2014/130. https://eprint.iacr.org/2014/130
[5] Biehl, Meyer, Müller. Differential fault attacks on elliptic curve cryptosystems. CRYPTO 2000. https://doi.org/10.1007/3-540-44598-6_8
[6] Antipa, Brown, Menezes, Struik, Vanstone. Validation of elliptic curve public keys. PKC 2003. https://www.iacr.org/archive/pkc2003/25670211/25670211.pdf
[7] Jager, Schwenk, Somorovsky. Practical invalid curve attacks on TLS-ECDH. ESORICS 2015. https://doi.org/10.1007/978-3-319-24174-6_21
[8] NVD CVE-2015-7940. https://nvd.nist.gov/vuln/detail/CVE-2015-7940
[9] Neves, Tibouchi. Degenerate curve attacks. PKC 2016. https://eprint.iacr.org/2015/1233
[10] Biham, Neumann. Breaking the Bluetooth pairing: the fixed coordinate invalid curve attack. SAC 2019 (venue UNVERIFIED). https://eprint.iacr.org/2019/1043
[11] Fouque, Lercier, Réal, Valette. Fault attack on elliptic curve Montgomery ladder implementation. FDTC 2008. https://www.di.ens.fr/~fouque/pub/fdtc08.pdf
[12] Bernstein, Lange. SafeCurves, twist security (Curve448 row values not extracted). https://safecurves.cr.yp.to/twist.html
[13] Hamburg. Ed448-Goldilocks. https://eprint.iacr.org/2015/625 ; https://ed448goldilocks.sourceforge.net/
[14] Lim, Lee. A key recovery attack on discrete log-based schemes using a prime order subgroup. CRYPTO 1997. https://doi.org/10.1007/BFb0052240
[15] Cremers, Jackson (see [101]).
[16] Chalkias, Garillot, Nikolaenko. Taming the many EdDSAs. SSR 2020. https://eprint.iacr.org/2020/1244
[17] de Valence. It's 255:19AM (2020 blog; read via secondary sources) and ZIP-215. https://zips.z.cash/zip-0215
[18] Brendel, Cremers, Jackson, Zhao. The provable security of Ed25519. IEEE S&P 2021. https://doi.org/10.1109/SP40001.2021.00042
[19] luigi1111, Spagni. Disclosure of a major bug in CryptoNote based currencies. 2017. https://getmonero.org/2017/05/17/disclosure-of-a-major-bug-in-cryptonote-based-currencies.html
[20] A post mortem of the burning bug. 2018. https://getmonero.org/2018/09/25/a-post-mortum-of-the-burning-bug.html
[21] RFC 8032. https://www.rfc-editor.org/rfc/rfc8032
[22] RFC 7748 (errata: https://www.rfc-editor.org/errata/rfc7748). https://www.rfc-editor.org/rfc/rfc7748
[23] libsodium scalarmult_curve25519.c. https://github.com/jedisct1/libsodium/blob/master/src/libsodium/crypto_scalarmult/curve25519/scalarmult_curve25519.c
[24] Soatok. Cryptographic issues in Matrix's Rust library vodozemac. 2026. https://soatok.blog/2026/02/17/cryptographic-issues-in-matrixs-rust-library-vodozemac/
[25] Matrix.org. Analysis of reported issues in vodozemac. 2026. https://matrix.org/blog/2026/02/analysis-of-reported-issues-in-vodozemac/
[26] ed25519-speccheck. https://github.com/novifinancial/ed25519-speccheck
[27] Naccache, Smart, Stern. Projective coordinates leak. EUROCRYPT 2004. https://doi.org/10.1007/978-3-540-24676-3_16
[28] Aldaya, García, Brumley. From A to Z: projective coordinates leakage in the wild. TCHES 2020(3). https://eprint.iacr.org/2020/432
[29] Goubin. A refined power-analysis attack on elliptic curve cryptosystems. PKC 2003. https://www.iacr.org/archive/pkc2003/25670199/25670199.pdf
[30] Akishita, Takagi. Zero-value point attacks on elliptic curve cryptosystem. ISC 2003. https://doi.org/10.1007/10958513_17
[31] Howgrave-Graham, Smart. Lattice attacks on digital signature schemes. Des. Codes Cryptogr. 2001. https://doi.org/10.1023/A:1011214926272
[32] Nguyen, Shparlinski. The insecurity of DSA with partially known nonces. J. Cryptology 2002. https://doi.org/10.1007/s00145-002-0021-3
[33] Nguyen, Shparlinski. The insecurity of ECDSA with partially known nonces. Des. Codes Cryptogr. 2003. https://www.di.ens.fr/~pnguyen/pub_NgSh02.htm
[34] Ryan. Return of the hidden number problem. TCHES 2019(1). https://tches.iacr.org/index.php/TCHES/article/view/7337
[35] Jancar, Sedlacek, Svenda, Sys. Minerva: the curse of ECDSA nonces. TCHES 2020(4). https://eprint.iacr.org/2020/728
[36] Moghimi, Sunar, Eisenbarth, Heninger. TPM-FAIL. USENIX Security 2020. https://arxiv.org/abs/1911.05673
[37] Sun, Espitau, Tibouchi, Abe. Guessing bits: improved lattice attacks on (EC)DSA with nonce leakage. https://eprint.iacr.org/2021/455
[38] Xu, Dai, Wu, Lin. Improved attacks on (EC)DSA with nonce leakage by lattice sieving with predicate. TCHES 2023. https://tches.iacr.org/index.php/TCHES/article/view/10294
[39] Gao, Wang, Hu, He. Attacking ECDSA with nonce leakage by lattice sieving: bridging the gap with Fourier analysis. ASIACRYPT 2024. https://eprint.iacr.org/2024/296
[40] Albrecht, Heninger. On bounded distance decoding with predicate. EUROCRYPT 2021. https://eprint.iacr.org/2020/1540
[41] Aranha, Novaes, Takahashi, Tibouchi, Yarom. LadderLeak. CCS 2020. https://eprint.iacr.org/2020/615
[42] Breitner, Heninger. Biased nonce sense. FC 2019. https://eprint.iacr.org/2019/023
[43] Merget, Brinkmann, Aviram, Somorovsky, Mittmann, Schwenk. Raccoon attack. USENIX Security 2021. https://eprint.iacr.org/2020/1151
[44] RUSTSEC-2026-0625. https://api.osv.dev/v1/vulns/RUSTSEC-2026-0625
[45] Romailler, Pelissier. Practical fault attack against Ed25519 and EdDSA. FDTC 2017. https://doi.org/10.1109/FDTC.2017.12
[46] Poddebniak, Somorovsky, Schinzel, Lochter, Rösler. Attacking deterministic signature schemes using fault attacks. EuroS&P 2018. https://eprint.iacr.org/2017/1014
[47] Ambrose, Bos, Fay, Joye, Lochter, Murray. Differential attacks on deterministic signatures. CT-RSA 2018. https://doi.org/10.1007/978-3-319-76953-0_18
[48] Samwel, Batina, Bertoni, Daemen, Susella. Breaking Ed25519 in WolfSSL. CT-RSA 2018. https://doi.org/10.1007/978-3-319-76953-0_1
[49] Aranha, Orlandi, Takahashi, Zaverucha. Security of hedged Fiat-Shamir signatures under fault attacks. EUROCRYPT 2020. https://eprint.iacr.org/2019/956
[50] Pornin. RFC 6979, section 3.6. https://www.rfc-editor.org/rfc/rfc6979
[51] Hedged ECDSA and EdDSA signatures (CFRG Internet-Draft; not an RFC). https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-det-sigs-with-noise-05
[52] RUSTSEC-2022-0093. https://rustsec.org/advisories/RUSTSEC-2022-0093
[53] RUSTSEC-2026-0662. https://rustsec.org/advisories/RUSTSEC-2026-0662
[54] RFC 9380, Hashing to elliptic curves. https://www.rfc-editor.org/rfc/rfc9380
[55] RFC 9380 errata. https://www.rfc-editor.org/errata/rfc9380
[56] Vanhoef, Ronen. Dragonblood. IEEE S&P 2020. https://papers.mathyvanhoef.com/dragonblood.pdf
[57] Wuille. BIP-66, strict DER signatures. https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki
[58] Lau, Wuille. BIP-146, signature encoding malleability (low-S). https://github.com/bitcoin/bips/blob/master/bip-0146.mediawiki
[59] SEC 1 v2.0, section 4.1.6. https://www.secg.org/sec1-v2.pdf
[60] CVE-2022-21449 analysis (JFrog). https://jfrog.com/blog/cve-2022-21449-psychic-signatures-analyzing-the-new-java-crypto-vulnerability/
[61] CVE-2020-0601. https://kb.cert.org/vuls/id/849224/
[62] see [5].
[63] Blömer, Otto, Seifert. Sign change fault attacks on elliptic curve cryptosystems. FDTC 2006. https://eprint.iacr.org/2004/227
[64] Murdock, Oswald, Garcia, Van Bulck, Gruss, Piessens. Plundervolt. IEEE S&P 2020. https://www.gruss.cc/files/plundervolt.pdf
[65] Chen, Vasilakis, Murdock, Dean, Oswald, Garcia. VoltPillager. USENIX Security 2021. https://research.birmingham.ac.uk/files/108548749/VoltPillager.pdf
[66] Derya, Tol, Sunar. FAULT+PROBE: a generic Rowhammer-based bit recovery attack. https://arxiv.org/abs/2406.06943
[67] Simon, Chisnall, Anderson. What you get is what you C. EuroS&P 2018. https://www.cl.cam.ac.uk/~rja14/Papers/whatyouc.pdf
[68] Schneider, Lain, Puddu, Dutly, Capkun. Breaking bad: how compilers break constant-time implementations. ASIA CCS 2025. https://arxiv.org/abs/2410.13489
[69] Geimer, Maurice. Fun with flags: how compilers break and fix constant-time code. https://arxiv.org/abs/2507.06112
[70] Jancar, Fourné, De Almeida Braga, Sabt, Schwabe, Barthe, Fouque, Acar. "They're not that hard to mitigate". IEEE S&P 2022. https://eprint.iacr.org/2021/1650
[71] RUSTSEC-2024-0344. https://rustsec.org/advisories/RUSTSEC-2024-0344
[72] RUSTSEC-2026-0385. https://rustsec.org/advisories/RUSTSEC-2026-0385
[73] RUSTSEC-2026-0387. https://rustsec.org/advisories/RUSTSEC-2026-0387
[74] RUSTSEC-2025-0144. https://rustsec.org/advisories/RUSTSEC-2025-0144
[75] Trail of Bits. Constant-time support for LLVM. 2025. https://blog.trailofbits.com/2025/12/02/introducing-constant-time-support-for-llvm-to-protect-cryptographic-code/
[76] Daniel, Bardin, Rezk. Binsec/Rel. IEEE S&P 2020. https://doi.org/10.1109/SP40000.2020.00074
[77] Langley. ctgrind. https://github.com/agl/ctgrind
[78] Reparaz, Balasch, Verbauwhede. Dude, is my code constant time? ePrint 2016/1123 (DATE 2017 venue UNVERIFIED). https://eprint.iacr.org/2016/1123
[79] Cauligi, Disselkoen, Gleissenthall, Tullsen, Stefan, Rezk, Barthe. Constant-time foundations for the new Spectre era. PLDI 2020. https://arxiv.org/abs/1910.01755
[80] Watt, Renner, Popescu, Cauligi, Stefan. CT-Wasm. POPL 2019. https://doi.org/10.1145/3290390
[81] Wang, Paccagnella, He, Shacham, Fletcher, Kohlbrenner. Hertzbleed. USENIX Security 2022. https://www.usenix.org/conference/usenixsecurity22/presentation/wang-yingchen
[82] Vicarte, Flanders, Paccagnella, Garrett-Grossman, Morrison, Fletcher, Kohlbrenner. Augury. IEEE S&P 2022. https://doi.org/10.1109/SP46214.2022.9833570
[83] Chen, Wang, Shome, Fletcher, Kohlbrenner, Paccagnella, Genkin. GoFetch. USENIX Security 2024. https://gofetch.fail/
[84] Barthe, Cauligi, Grégoire, Koutsos, Liao, Oliveira, Priya, Rezk, Schwabe. High-assurance cryptography in the Spectre era. IEEE S&P 2021. https://eprint.iacr.org/2020/1104
[85] Kim, Genkin, Yarom. SLAP. IEEE S&P 2025. https://doi.org/10.1109/SP61157.2025.00098
[86] Kim, Chuang, Genkin, Yarom. FLOP. USENIX Security 2025. https://www.usenix.org/conference/usenixsecurity25/presentation/kim-jason
[87] Schindler. A timing attack against RSA with the Chinese remainder theorem. CHES 2000. https://doi.org/10.1007/3-540-44499-8_8
[88] Walter, Thompson. Distinguishing exponent digits by observing modular subtractions. CT-RSA 2001. https://doi.org/10.1007/3-540-45353-9_15
[89] Kario. Everlasting ROBOT: the Marvin attack. ESORICS 2023. https://eprint.iacr.org/2023/1442
[90] RUSTSEC-2023-0071. https://rustsec.org/advisories/RUSTSEC-2023-0071
[91] Brumley, Barbosa, Page, Vercauteren. Practical realisation and elimination of an ECC-related software bug attack. CT-RSA 2012. https://doi.org/10.1007/978-3-642-27954-6_11
[92] Devlin, Valsorda. Squeezing a key through a carry bit. Black Hat USA 2018. https://i.blackhat.com/us-18/Wed-August-8/us-18-Valsorda-Squeezing-A-Key-Through-A-Carry-Bit-wp.pdf
[93] Bernstein, Yang. Fast constant-time gcd computation and modular inversion. TCHES 2019(3). https://doi.org/10.46586/tches.v2019.i3.340-398
[94] libsecp256k1, safegcd_implementation.md. https://github.com/bitcoin-core/secp256k1/blob/master/doc/safegcd_implementation.md
[95] Wuille. safegcd-bounds. https://github.com/sipa/safegcd-bounds
[96] Pornin. Optimized binary GCD for modular inversion. https://eprint.iacr.org/2020/972
[97] Mahboubi, Melquiond, Strub, Vallejos Parada. Functional correctness of an optimized modular inversion algorithm. ITP 2026. https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ITP.2026.9
[98] zeroize crate documentation. https://docs.rs/zeroize
[99] GHSA-j9xq-69pf-pcm8 (CVE-2026-22700). https://github.com/RustCrypto/elliptic-curves/security/advisories/GHSA-j9xq-69pf-pcm8
[100] Brown, Gallant. The static Diffie-Hellman problem. ePrint 2004/306. https://eprint.iacr.org/2004/306
[101] Cremers, Jackson. Prime, order please! CSF 2019. https://eprint.iacr.org/2019/526
[102] Bellare, Garay, Rabin. Fast batch verification for modular exponentiation and digital signatures. EUROCRYPT 1998. https://doi.org/10.1007/BFb0054130
[103] see [16].
[104] RFC 9496, ristretto255 and decaf448. https://www.rfc-editor.org/rfc/rfc9496
