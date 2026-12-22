# Rust cryptography: advisories and security fixes (as of 2026-12-22)

## Method and caveats
- Sources: a clone of rustsec/advisory-db (HEAD 068bac9, 2026-12-21), the OSV API, clones of RustCrypto/dalek repos (elliptic-curves HEAD 42d76c2, 2026-12-09), and web pages. RUSTSEC links below point to rustsec.org; I read their text from the clone, not the web pages.
- "No advisory found" means none in that clone or in my OSV queries. It is not proof that none exists.
- Versions come from the advisory `patched`/`unaffected` fields.

## Headlines
1. **P-521 ECDSA key recovery (Dec 2026).** `ecdsa` 0.17.0 took the low 521 bits of a 66-byte prehash, while RFC 6979 nonce derivation took the leftmost 521. Two prehashes can share k with different z.
2. **curve25519-dalek AVX-512 (Nov 2026).** A lazy-negation bias (16p) was too small for some unreduced limbs, giving wrong points. Affected 1.1.0 to 5.0.0 (opt-in backends in most versions).
3. **Compiler-induced branches are recurring**: curve25519-dalek 2024, cmov/ARM32, ctutils, crypto-bigint (incl. Thumb-1), orion.
4. **RustSec has no entry** for k256, p256, p384, p224, p192, bp256, bp384, sm2, bignp256, ed448-goldilocks, x448, primeorder, primefield, hash2curve, wnaf or elliptic-curve. In that repo only p521 has a RUSTSEC entry; sm2 has three GHSAs that RustSec lacks. `cargo audit` users who rely on RustSec alone would miss the sm2 ones.

## Part 1A: Elliptic curves, signatures, bigint

| ID | Crate: affected / fixed | Class | Root cause | Fix |
|---|---|---|---|---|
| [RUSTSEC-2026-0662](https://rustsec.org/advisories/RUSTSEC-2026-0662.html) | p521 0.14.0-rc.15..0.14.0 / 0.14.1 | nonce reuse | Via ecdsa bug below, deterministic `sign_prehash` with 66+ byte prehash | Require ecdsa 0.17.1; rotate keys ([#2010](https://github.com/RustCrypto/elliptic-curves/pull/2010)) |
| [RUSTSEC-2026-0675](https://rustsec.org/advisories/RUSTSEC-2026-0675.html) (**withdrawn 2026-12-15**; reason UNVERIFIED) / GHSA-q4jv-mw9p-7hvp | ecdsa 0.17.0-rc.23..0.17.0 / 0.17.1 | nonce reuse, interop | `bytes2scalar` kept low n bits, not `bits2int` leftmost bits; only orders with bits % 8 != 0 | `bits2scalar` shifts right ([sig#1451](https://github.com/RustCrypto/signatures/pull/1451)). Re-signing an old long prehash after upgrade can also leak the key |
| [GHSA-w3g8-fp6j-wvqw](https://github.com/RustCrypto/elliptic-curves/security/advisories/GHSA-w3g8-fp6j-wvqw) / CVE-2026-22698 | sm2 0.14.0-pre.0..rc.4 / later | biased nonce | SM2-PKE `next_k` passed a byte count to an API expecting bits, so k was about 32 bits | `NonZeroScalar::try_generate_from_rng` (e4f7778) |
| [GHSA-78p6-6878-8mj6](https://github.com/RustCrypto/elliptic-curves/security/advisories/GHSA-78p6-6878-8mj6) / CVE-2026-22699 | same | panic | `CtOption::unwrap` on off-curve C1; clippy `unwrap_used` missed it | return Error (#1602) |
| [GHSA-j9xq-69pf-pcm8](https://osv.dev/vulnerability/GHSA-j9xq-69pf-pcm8) / CVE-2026-22700 | same | panic | `split_at` on short ciphertext | `split_at_checked` (#1603) |
| [RUSTSEC-2024-0344](https://rustsec.org/advisories/RUSTSEC-2024-0344.html) / CVE-2024-58262 | curve25519-dalek <4.1.3 | timing | In `Scalar29/52::sub`, LLVM saw the borrow-derived mask could be zero and emitted `jns` to skip the add-back loop | volatile-read barrier ([#659](https://github.com/dalek-cryptography/curve25519-dalek/pull/659), #661); later `subtle::BlackBox` (#662) |
| [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) | curve25519-dalek 1.1.0..5.0.0 / 5.1.0 | arithmetic correctness | AVX-512 `F51x4Unreduced::negate_lazy` computed 16p - v; product limbs slightly above 2^55 underflow | bias 32p ([#934](https://github.com/dalek-cryptography/curve25519-dalek/issues/934)). x25519 unaffected; serial, fiat, AVX2 fine |
| [RUSTSEC-2022-0093](https://rustsec.org/advisories/RUSTSEC-2022-0093.html) / CVE-2022-50237 | ed25519-dalek <2 | signing oracle | Signing took public key A separately from the secret. R ignores A but the challenge includes it, so two A values give two S for one R | v2 couples the keys; decoupled form only in `hazmat` |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) | crypto-bigint <0.7.6 (advice: 0.7.9; 0.7.6-0.7.8 yanked) | timing | Secret branches in `borrowing_sub`, trailing zeros, `div_rem`, Montgomery mul; early-exit `UintRef` eq; `BoxedMontyForm::invert` branched on invertibility | branch removal, `cargo checkct` ([#1365](https://github.com/RustCrypto/crypto-bigint/pull/1365)) |
| [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) / CVE-2023-49092 (Marvin) | rsa <0.10.0 | timing oracle | Variable-time `num-bigint-dig` private operation and padding handling | crypto-bigint, implicit-rejection guidance; 0.10.0 released 2026-11-08 |
| [GHSA-9c48-w39g-hm26](https://github.com/RustCrypto/RSA/security/advisories/GHSA-9c48-w39g-hm26) / CVE-2026-21895 | rsa <0.9.10 | panic | A prime equal to 1 panics in key construction | return error |
| [RUSTSEC-2019-0027](https://rustsec.org/advisories/RUSTSEC-2019-0027.html) / CVE-2019-25003 | libsecp256k1 <0.3.1 | timing | `Scalar::check_overflow` not constant-time | rewrite |
| [RUSTSEC-2021-0076](https://rustsec.org/advisories/RUSTSEC-2021-0076.html) / CVE-2021-38195 | libsecp256k1 <0.5.0 | non-canonical / malleability | Accepted r or s >= n (silently reduced) | overflow flag checked. Crate unmaintained (RUSTSEC-2025-0161) |
| [RUSTSEC-2022-0070](https://rustsec.org/advisories/RUSTSEC-2022-0070.html) | secp256k1 0.14..0.24.1 (patched 0.22.2, 0.23.5, 0.24.2) | memory safety | Lifetime bounds on `preallocated_gen_new` allowed use-after-free and invalid free | tighten bounds |
| [RUSTSEC-2026-0625](https://rustsec.org/advisories/RUSTSEC-2026-0625.html) | libcrux-ecdsa <0.0.10 | timing (lattice) | Short-circuit zero check leaked leading zero bytes of P-256 nonces and keys | constant-time check |
| [RUSTSEC-2026-0026](https://rustsec.org/advisories/RUSTSEC-2026-0026.html) / [0075](https://rustsec.org/advisories/RUSTSEC-2026-0075.html) | libcrux-ed25519 <0.0.6 / <0.0.7 | keygen entropy | Seed clamped before hashing (251 bits); after 100 failed RNG draws used an all-zero key | remove clamp; return error |
| [RUSTSEC-2026-0240](https://rustsec.org/advisories/RUSTSEC-2026-0240.html) | dcrypt-sign <2.0.0 | universal forgery | Identity accepted as Ed25519 key, so (R=B, S=1) verifies any message; small-order and non-canonical inputs too | ed25519-dalek strict |
| [RUSTSEC-2026-0602](https://rustsec.org/advisories/RUSTSEC-2026-0602.html) | dryoc <2.0.1 | signing oracle | Imported 64-byte keypair's embedded A not checked against seed (same shape as 2022-0093) | re-derive A |
| [RUSTSEC-2026-0603](https://rustsec.org/advisories/RUSTSEC-2026-0603.html) | dryoc <1.0.0 | low-order / contributory | No all-zero check; 0.5.1-0.9.x also reduced the clamped X25519 scalar mod l, leaking 2 bits against torsion points | RFC 7748 `mul_clamped`, reject zero |
| [RUSTSEC-2017-0001](https://rustsec.org/advisories/RUSTSEC-2017-0001.html) | sodiumoxide <0.0.14 | low-order | `scalarmult` accepted all-zero public key | reject |
| [RUSTSEC-2026-0609](https://rustsec.org/advisories/RUSTSEC-2026-0609.html) / [0615](https://rustsec.org/advisories/RUSTSEC-2026-0615.html) | sequoia-openpgp <2.5.0 | degenerate keys | DSA g=1,y=1 (Nettle/OpenSSL) and Ed25519 identity/low-order keys accepted | reject |

## Part 1B: Post-quantum

| ID | Crate / fixed | Class | Root cause and fix |
|---|---|---|---|
| [RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html) / CVE-2026-22705 | ml-dsa <0.1.0-rc.3 | timing | Hardware division by 2*gamma2 in `Decompose` on secret values; Barrett |
| [GHSA-5x2r-hc65-25f9](https://github.com/RustCrypto/signatures/security/advisories/GHSA-5x2r-hc65-25f9) / CVE-2026-24850 | ml-dsa <0.1.0-rc.4 | malleability | Regression changed `<` to `<=` in hint-index monotonic check |
| [GHSA-h37v-hp6w-2pp8](https://github.com/RustCrypto/signatures/security/advisories/GHSA-h37v-hp6w-2pp8) | ml-dsa <0.1.0-rc.5 | logic | `UseHint` treated r0 = 0 as positive; valid signatures rejected |
| [RUSTSEC-2023-0079](https://rustsec.org/advisories/RUSTSEC-2023-0079.html) | pqc_kyber, no fix | timing (KyberSlash) | Secret numerator divided by q |
| [RUSTSEC-2026-0290](https://rustsec.org/advisories/RUSTSEC-2026-0290.html) | pqc_kyber `avx2`, no fix | CCA break | `cmov` is a no-op, so Fujisaki–Okamoto implicit rejection never happens; key recovered in 4,272 queries (ML-KEM-768). Crate unmaintained (0289) |
| [RUSTSEC-2026-0426](https://rustsec.org/advisories/RUSTSEC-2026-0426.html) | orion 0.17.16 / 0.18.1 | timing (LLVM) | `conditional_sub_u32` became a branch without cmov (i586, s390x; ML-DSA also x86_64) |
| [RUSTSEC-2026-0076](https://rustsec.org/advisories/RUSTSEC-2026-0076.html) / [0077](https://rustsec.org/advisories/RUSTSEC-2026-0077.html) | libcrux-ml-dsa <0.0.8 | panic; verify logic | Last-row hint counter unbounded; wrong z-norm bound |
| [RUSTSEC-2026-0125](https://rustsec.org/advisories/RUSTSEC-2026-0125.html) / [0126](https://rustsec.org/advisories/RUSTSEC-2026-0126.html) | libcrux-ml-dsa <0.0.9 (AVX2) | forgery under malicious key; reduction | `use_hint` edge case; unreduced inverse-NTT inputs |
| [RUSTSEC-2025-0133](https://rustsec.org/advisories/RUSTSEC-2025-0133.html) | libcrux-intrinsics 0.0.4 | miscomputation | Wrong arguments in aarch64 `vxarq_u64` fallback |
| [RUSTSEC-2026-0585](https://rustsec.org/advisories/RUSTSEC-2026-0585.html) / [0586](https://rustsec.org/advisories/RUSTSEC-2026-0586.html) / [0651](https://rustsec.org/advisories/RUSTSEC-2026-0651.html) | pqcrypto-mlkem/-mldsa/-falcon, no fix | validation; verify; OOB read | Missing FIPS 203 input checks; no z-norm check (AVX2); unchecked deserialized length |
| [RUSTSEC-2026-0682](https://rustsec.org/advisories/RUSTSEC-2026-0682.html) | fips204 0.5.1 | possible overflow | Unreduced inverse-NTT inputs; no trigger known |

Unadvised: ml-dsa 0.1.3 and ml-kem 0.3.5/0.3.7 (Dec 2026) replace long multiplies with operand-dependent timing on Cortex-M3 and plain RV32I (CHANGELOGs; [sig#1528](https://github.com/RustCrypto/signatures/pull/1528)).

## Part 1C: Compiler barriers, symmetric, protocol, ZK

| ID | Crate / fixed | Class | Root cause |
|---|---|---|---|
| [RUSTSEC-2026-0003](https://rustsec.org/advisories/RUSTSEC-2026-0003.html) / CVE-2026-23519 | cmov <0.4.4 | timing | ARM32 portable fallback compiled to `bne` despite `black_box` |
| [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385.html) | ctutils <0.4.4 | timing | `const fn` mask generation and 32-bit `u128` compares emitted branches |
| [RUSTSEC-2026-0211](https://rustsec.org/advisories/RUSTSEC-2026-0211.html) / [0212](https://rustsec.org/advisories/RUSTSEC-2026-0212.html) | libcrux-aesgcm (use libcrux-aes 0.0.9); libcrux-secrets 0.0.6 | timing; wrong select | Tag check not CT in some builds; aarch64 asm `cmp` read undefined upper register bits |
| [RUSTSEC-2023-0096](https://rustsec.org/advisories/RUSTSEC-2023-0096.html) / CVE-2023-42811 | aes-gcm 0.10.3 | release of unverified plaintext | `decrypt_in_place_detached` left plaintext after tag failure |
| [RUSTSEC-2019-0029](https://rustsec.org/advisories/RUSTSEC-2019-0029.html) | chacha20 0.2.3 | keystream reuse | 32-bit block counter wrap |
| [RUSTSEC-2021-0100](https://rustsec.org/advisories/RUSTSEC-2021-0100.html) / [2019-0019](https://rustsec.org/advisories/RUSTSEC-2019-0019.html) | sha2 0.9.8; blake2 0.8.1 | miscomputation | Buggy AVX2 multi-block path; wrong HMAC block size |
| [RUSTSEC-2026-0199](https://rustsec.org/advisories/RUSTSEC-2026-0199.html) | bcrypt 0.19.2 | panic | Non-char-boundary slicing (regression whose test went ineffective) |
| [RUSTSEC-2025-0009](https://rustsec.org/advisories/RUSTSEC-2025-0009.html) / CVE-2025-4432 | ring 0.17.12 | panic | Counter overflow with overflow checks (QUIC header mask) |
| [RUSTSEC-2021-0115](https://rustsec.org/advisories/RUSTSEC-2021-0115.html) | zeroize_derive 1.1.1 | zeroization | No `Drop` for enums |
| [RUSTSEC-2021-0023](https://rustsec.org/advisories/RUSTSEC-2021-0023.html) / [2019-0035](https://rustsec.org/advisories/RUSTSEC-2019-0035.html) | rand_core 0.6.2; 0.4.2 | short seed; UB | Wrong length check in `read_u32_into`; unaligned casts. getrandom: none found |
| [RUSTSEC-2019-0026](https://rustsec.org/advisories/RUSTSEC-2019-0026.html) | sodiumoxide 0.2.5 | logic | `Digest::eq` compared self to self |
| [RUSTSEC-2022-0011](https://rustsec.org/advisories/RUSTSEC-2022-0011.html) | rust-crypto, no fix | miscomputation | AES output depended on memory beyond the key |
| [RUSTSEC-2026-0428](https://rustsec.org/advisories/RUSTSEC-2026-0428.html) / [2018-0012](https://rustsec.org/advisories/RUSTSEC-2018-0012.html) | orion | state reset | Cached key length; reset skipped |
| [RUSTSEC-2026-0071](https://rustsec.org/advisories/RUSTSEC-2026-0071.html) (also 0069, 0070) | hpke-rs 0.6.0 | nonce reuse | `u32` sequence number wrapped |
| [RUSTSEC-2023-0068](https://rustsec.org/advisories/RUSTSEC-2023-0068.html) | cocoon 0.4.0 | nonce reuse | Cloned `StdRng` repeated nonce |
| [RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382.html), [0098](https://rustsec.org/advisories/RUSTSEC-2026-0098.html), [0099](https://rustsec.org/advisories/RUSTSEC-2026-0099.html), [0049](https://rustsec.org/advisories/RUSTSEC-2026-0049.html) | rustls-webpki | path validation | Distrusted intermediates; URI and wildcard name constraints; CRL distribution-point matching |
| [RUSTSEC-2024-0398](https://rustsec.org/advisories/RUSTSEC-2024-0398.html) | sharks, no fix (use blahaj) | bias | Shamir coefficients drawn from [1,255] |
| [RUSTSEC-2024-0391/0392/0393](https://rustsec.org/advisories/RUSTSEC-2024-0393.html) | paillier-zk, cggmp21 | Fiat-Shamir | Ambiguous challenge encoding |
| [RUSTSEC-2025-0129](https://rustsec.org/advisories/RUSTSEC-2025-0129.html)/0130; [0127](https://rustsec.org/advisories/RUSTSEC-2025-0127.html)/0128 | cggmp21 0.6.3 / cggmp24 | key extraction; forgery | Missing ZK-proof check; presignatures with HD derivation or raw hashes |
| [RUSTSEC-2026-0601](https://rustsec.org/advisories/RUSTSEC-2026-0601.html) | wsts 15.0.1 | DKG validation | FROST coordinator stored unvalidated commitments |
| [GHSA-wgq8-vr6r-mqxm](https://github.com/ZcashFoundation/frost/security/advisories/GHSA-wgq8-vr6r-mqxm) | frost-core 2.2.0 | protocol | Share refresh accepted smaller `min_signers` |
| [GHSA-ww9q-8r59-xv46](https://github.com/ZcashFoundation/zebra/security/advisories/GHSA-ww9q-8r59-xv46) / CVE-2026-54496 | halo2_gadgets (OSV lists 0.5.0 among fixed versions; per-package mapping UNVERIFIED) | ZK soundness | Missing copy constraint left the base point of variable-base scalar mul under-constrained; Orchard double-spend possible |
| [RUSTSEC-2021-0075](https://rustsec.org/advisories/RUSTSEC-2021-0075.html) | ark-r1cs-std 0.3.1 | ZK soundness | `mul_by_inverse` added no constraint |
| [RUSTSEC-2026-0664](https://rustsec.org/advisories/RUSTSEC-2026-0664.html) | ark-crypto-primitives 0.5.1 / 0.6.1 | forgery | Cached Merkle node never compared, so later openings auto-pass |
| [RUSTSEC-2026-0004](https://rustsec.org/advisories/RUSTSEC-2026-0004.html) | triton-vm 2.0.0 | soundness | FRI randomness incorrectly sampled |

Also in RustSec but not tabulated: aws-lc-sys 2026-0044 to 0048, several `openssl` memory-safety items, rustls DoS and protocol items, vodozemac (non-CT base64, [2024-0354](https://rustsec.org/advisories/RUSTSEC-2024-0354.html); zeroization lost to disabled features, 2024-0342, 2026-0445/0451), snow, rsa forks (sad-rsa [2026-0622](https://rustsec.org/advisories/RUSTSEC-2026-0622.html): leading-zero timing). No RustSec entry found for bls12_381, jubjub, ff, group, pairing, bellman, halo2_proofs, snarkVM/OS, pasta_curves, ark-ff/ec, aes-gcm-siv, chacha20poly1305, ocb3, deoxys, argon2, scrypt, getrandom, ml-kem, or the RustCrypto format crates.

## Part 1D: Security-relevant fixes without an advisory

### RustCrypto/elliptic-curves
| Fix | Class | Detail |
|---|---|---|
| [#1946](https://github.com/RustCrypto/elliptic-curves/pull/1946) sm2 (merged 10-02) | invalid acceptance | [s']G+[t]PA could be infinity; its x read as 0, so r == e passed. Author: needs the private key, so conformance, not forgery |
| [#1942](https://github.com/RustCrypto/elliptic-curves/pull/1942) | encoding | Encrypt emitted compressed C1 since #1687; restored 04&#124;&#124;x&#124;&#124;y. Interop, no stated security impact |
| [#1938](https://github.com/RustCrypto/elliptic-curves/pull/1938) | DoS | Empty plaintext made the all-zero-KDF retry loop spin forever; now errors |
| [#2001](https://github.com/RustCrypto/elliptic-curves/pull/2001) (d231358) | unverified plaintext | Plaintext left in caller buffer on C3 failure; now zeroed, compare is constant-time |
| [#2028](https://github.com/RustCrypto/elliptic-curves/pull/2028) (**open**) | spec check | Decrypt omits all-zero-KDF check (GB/T 32918.4 B4) |
| [#1944](https://github.com/RustCrypto/elliptic-curves/pull/1944) wnaf (read from git; web page 404) | overflow | Window 7/8: `width` (128/256) exceeds `i8`; panic in debug (`try_from().expect`), truncating cast in release. Now `-(width - window_val)`. Release carrying fix UNVERIFIED |
| [#1983](https://github.com/RustCrypto/elliptic-curves/pull/1983) k256+p256 | wrong derivation | `FromUniformBytes` for `Scalar` read big-endian though the trait specifies little-endian; no security impact discussed |
| [#1934](https://github.com/RustCrypto/elliptic-curves/pull/1934) bignp256 | exceptional-input panic | bake-SWU `invert().unwrap()` for s in {0,1,p-1}; substitute 0 in constant time |
| [#1987](https://github.com/RustCrypto/elliptic-curves/pull/1987) | hygiene | Macro hygiene, tests (from tiny-curve work), removed size asserts in `from_u32/u64`; no security claim |
| [#1997](https://github.com/RustCrypto/elliptic-curves/pull/1997) | performance | `#[inline]` on selects; branch-free checked on x86-64 only |
| #1898 (a955b37) | BIP340 conformance | Schnorr nonce k not reduced mod n (rejection chance negligible) |
| #1932 (6930843) bignp256 | nonce derivation | `bign-genk` got reduced H instead of the original prehash |
| #1930 (4abefa7) | parameter units | hash-to-curve security level given in bits (128) where bytes (16) expected |
| #1862 (8b7dd1c), #1029 (c2d5947), #977 (2bb8aa8) k256 | normalization; CT | Batch normalization mishandled non-normalized field elements/identity; earlier version branched on z |
| #1538, #1569 p521 | arithmetic | `sqn(0)` squared once; wrong scalar multiplicative generator broke `sqrt` |
| #1267 (2f80a3d) | inversion bound | Bernstein-Yang iteration count used byte size x 8, not field `NUM_BITS` |
| #1457, #1281, #1347 ed448 | canonicality | Hand-rolled is-zero broke `from_canonical_bytes`; invalid Scalars constructible; identity returned by RNG |
| #388, #385, #337 (2021), #81, #75 (2020) k256/p256 | arithmetic, CT | Missed field overflow condition; `is_high` off-by-one; mixed add wrong with identity; unreduced scalar add; table-select result discarded in favour of secret-indexed `precomp[di]` |
| #1056 | panic | Schnorr signature parsing from short slice |

Also: fd48447 (#2002, 2026-12-04) added a p256 README notice: maintainers are "assessing public reports about the security of P-256" and advise against it for new designs. This concerns the curve, not the crate. A [Bitsight summary](https://www.bitsight.com/blog/is-nist-p-256-elliptic-curve-broken) says no public attack is demonstrated. Treat any break claim as **UNVERIFIED**.

### crypto-bigint (correctness bugs with no separate advisory; [repo](https://github.com/RustCrypto/crypto-bigint))
- safegcd (Bernstein-Yang): iteration count fix (#918, 2025); modulus-1 edge case (#890); `u32` overflow of iteration count at >= 93558 bits, giving false "no inverse" and wrong gcd (#1346); `BoxedUint::invert_odd_mod` truncated results when modulus wider than input (#1367).
- Montgomery/multiplication: repeated squaring missed a full reduction (#1344); truncated Karatsuba lost a carry (#1305, reported as found with Codex by Trail of Bits); `wrapping_square` carry (#1309); `mul_mod_special` panic at c=0 and overflow at c=MAX (#1368); wrong carry from `try_sub_with_carry` (#1354).
- CT after the advisory: LLVM lowered widened/overflowing adds to branches on Thumb-1 (#1391, #1399, in 0.7.10/0.7.11 era); modulus-1 branch in `BoxedMontyParams::new` (#1401).

### RustCrypto/RSA 0.10 hardening (not advisories)
Fresh exponent blinding (#771), CRT blinding (#773), OAEP first-byte handling (#770), PSS panic (#769), reject even/repeated primes (#772, #774).

## Part 2: Ecosystem patterns

### (a) `subtle`
[Docs](https://docs.rs/subtle/latest/subtle/): `Choice` passes its `u8` through a volatile read (or `core::hint::black_box` behind a feature); invariant checks branch in debug builds; "best-effort". The barrier hides that the value is boolean but cannot bind later code generation. [Trail of Bits](https://blog.trailofbits.com/2022/01/26/part-1-the-life-of-an-optimization-barrier/) showed a failure mode on wasm: the volatile round trip stored the secret choice in exported linear memory, readable from JavaScript. std says [no language mechanism guarantees constant time](https://doc.rust-lang.org/stable/std/hint/fn.black_box.html). No RustSec advisory against `subtle` found.

### (b) rustc/LLVM turning CT code into branches
Documented in Rust crates: curve25519-dalek (x86 `jns`), cmov (ARM32 `bne`), ctutils, orion (i586/s390x/x86_64), crypto-bigint (Thumb-1), libcrux-aesgcm tag check. The pattern: source is mask arithmetic, LLVM proves the mask is 0 or all-ones and re-derives a condition; targets without cmov are most exposed. I found **no specific rust-lang/rust or llvm-project issue numbers**; do not cite any without checking. LLVM work on [`ct.select`](https://discourse.llvm.org/t/rfc-constant-time-coding-support/87781) ([Trail of Bits 2025](https://blog.trailofbits.com/2025/12/02/introducing-constant-time-support-for-llvm-to-protect-cryptographic-code/)) notes x86 cmov conversion can turn selects into branches; Rust integration is not confirmed (UNVERIFIED).

### (c) fiat-crypto
No RustSec entry for `fiat-crypto`; no bug in generated code surfaced in my searches (not exhaustive). The [generated source](https://docs.rs/crate/fiat-crypto/latest/source/src/curve25519_64.rs) separates loose and tight limb types with documented per-limb bounds; proofs hold only under those preconditions, and hand-written glue is outside them. RustCrypto's #1267 was such a glue bug (Bernstein-Yang loop count). The dalek AVX-512 bug was a bound violation in unverified hand-written code.

### (d) crypto-bigint inversion and Montgomery
See 1D. Real bugs existed in both, mostly at edges: mixed precision, huge precision, truncated outputs, carries.

### (e) zeroize
[Docs](https://docs.rs/zeroize/latest/zeroize/): volatile writes stop dead-store elimination, but moves leave copies; `Copy` types cannot zero on drop; registers and spills are not cleared; `Vec` reallocation leaves old buffers. Practical failures: derive on enums (2021-0115), and dependency features silently off (vodozemac).

### (f) Constant-time policy
[crypto-bigint](https://github.com/RustCrypto/crypto-bigint#security-notes): constant-time unless named `*_vartime`; assumes release builds without debug-assertions or overflow-checks; lists supported architectures (CI-checked: aarch64, riscv32, thumbv6, thumbv7em, x86_64); not suitable where multiply is variable-time. [k256](https://github.com/RustCrypto/elliptic-curves/tree/master/k256) makes the same multiplier exclusion. [p256](https://github.com/RustCrypto/elliptic-curves/tree/master/p256) says assembly has not been thoroughly assessed and the arithmetic was never independently audited. Deliberate exceptions: `*_vartime` / `MulVartime` / wNAF for verification; Ed448 verify documented as variable-time on public data. A single org-wide policy document: not found (UNVERIFIED).

### (g) Verification, fuzzing, Wycheproof
- BINSEC via `cargo checkct`, moving to `ctverify` (Dec 2026), in utils, crypto-bigint and RSA. I saw no equivalent in elliptic-curves.
- elliptic-curves: Wycheproof ECDSA tests in k256, p224, p256, p384, p521; proptest in several crates; no `fuzz/` directories per crate. None found referencing Wycheproof for sm2, bignp256, bp*, ed448.
- RSA has Wycheproof PKCS#1/PSS vectors. crypto-bigint was audited by NCC Group.
- Wycheproof vectors found real ML-KEM/ML-DSA defects (2026-0125, 0585, 0586) and the aes-gcm bug's test case.
- Formal verification: fiat-crypto backends; curve25519-dalek says serial backends have verification set up, with AVX2/AVX-512 planned.

### (h) EdDSA verification edge cases
[speccheck](https://github.com/novifinancial/ed25519-speccheck) ([paper](https://eprint.iacr.org/2020/1244.pdf)), a 2020-era table: Dalek `verify` and BoringSSL accept vectors 0-3 and 11 (small-order or mixed-order A/R, non-canonical A); both reject 4-10 (so cofactorless, S >= L rejected). `verify_strict` accepts only vector 3. `ring` has no row of its own; downstream project notes say it differs from strict dalek on 0, 1, 2, 11 (UNVERIFIED). Current versions may differ; rerun before quoting.

Ed448: I found no speccheck equivalent (UNVERIFIED that none exists). Reading ed448-goldilocks source: A must decompress on-curve and torsion-free and not be identity; R likewise; S must be canonical; S = 0 and identity R are rejected; the equation is cofactorless. Since torsion inputs are rejected at decompression, this looks strict; not tested by me. x448 `PublicKey::from_bytes` rejects low-order points, but `from_bytes_unchecked` does not.

## Cross-cutting lessons for the report
1. **Units and widths**: bits vs bytes (sm2 nonce, bignp256 level, Bernstein-Yang count), non-byte-aligned orders (P-521).
2. **Backend divergence**: AVX2/AVX-512/aarch64 paths fail alone (dalek, sha2, libcrux, pqc_kyber, pqcrypto). Differential testing is the natural control.
3. **Constant time is a property of the binary**, per target and profile.
4. **Decoupled or unchecked key material** recurs (ed25519-dalek, dryoc), as do missing identity/low-order checks.
5. **Advisory coverage is incomplete**: many fixes above have none.

## References
Fetched as web pages:
- https://github.com/RustCrypto/elliptic-curves/pull/1946, /1942, /1938, /1983, /1934, /1987, /1997, /2028
- https://github.com/dalek-cryptography/curve25519-dalek/issues/934
- https://docs.rs/subtle/latest/subtle/
- https://docs.rs/zeroize/latest/zeroize/
- https://blog.trailofbits.com/2022/01/26/part-1-the-life-of-an-optimization-barrier/
- https://github.com/novifinancial/ed25519-speccheck
- https://www.bitsight.com/blog/is-nist-p-256-elliptic-curve-broken

Read from clones or the OSV API:
- https://github.com/rustsec/advisory-db
- https://api.osv.dev/v1/query
- https://github.com/RustCrypto/elliptic-curves, /signatures, /traits, /crypto-bigint, /RSA, /formats, /KEMs, /AEADs, /password-hashes, /utils
- https://github.com/dalek-cryptography/curve25519-dalek

Found via search, not fetched:
- https://eprint.iacr.org/2020/1244.pdf
- https://doc.rust-lang.org/stable/std/hint/fn.black_box.html
- https://blog.trailofbits.com/2022/02/01/part-2-rusty-crypto/
- https://blog.trailofbits.com/2025/12/02/introducing-constant-time-support-for-llvm-to-protect-cryptographic-code/
- https://discourse.llvm.org/t/rfc-constant-time-coding-support/87781
- https://internals.rust-lang.org/t/optimization-barriers-suitable-for-cryptographic-use/21047
- https://docs.rs/crate/fiat-crypto/latest/source/src/curve25519_64.rs
- https://nvd.nist.gov/vuln/detail/CVE-2026-22698
- https://osv.dev/vulnerability/GHSA-j9xq-69pf-pcm8
