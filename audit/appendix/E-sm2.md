# Appendix E — sm2 0.14.0 (SM2DSA, SM2PKE)

Agent summary. Scratch: `/tmp/claude-0/s/304957330756/scratchpad/E-sm2/` (`p/src/main.rs` edge cases + fuzzer, `q/src/main.rs` + `gt.py` differential test). Paths relative to `sm2/src/`.

## Summary
- No signature forgery or key recovery through verification, decryption or DER parsers for honestly generated keys; no invalid-curve path; commit b37ef18 (point at infinity) is complete.
- Most serious: `Debug` on `DecryptingKey` prints the private key.
- PKE decryption leaves unauthenticated plaintext in the caller's buffer when the C3 tag check fails, and compares the tag with `!=`.
- Decryption omits the spec's "t is all zeros" rejection (sibling of the empty-plaintext fix 3cb8f49).
- `d = n−1` is accepted as a signing key; `sign()` then panics.
- Tests pass on both backends; Python differential checks 2300 cases / 0 mismatches; 600k mutated/random inputs caused no panics.

## Findings
1. **`DecryptingKey` Debug prints the secret scalar — High if logged, CONFIRMED.** `pke/decrypting.rs:157-164`: `.field("private_key", &self.secret_scalar.as_ref())`. Output: `DecryptingKey { private_key: Scalar(0x…0123456789ABCDEF), …`. `SigningKey` (`dsa/signing.rs:186`) correctly omits its scalar. Fix: remove the field; `finish_non_exhaustive()`.
2. **Unverified plaintext released on tag failure — Medium, CONFIRMED.** `pke/decrypting.rs:202-219` via public `decrypt_cipher_with_buf`: `kdf` writes M′ = C2 ⊕ t into `out`; C3 checked afterwards; `out` not cleared on failure (`result=Err buf="TOP SECRET PLAINTEXT"`); allocating `decrypt()` drops its `Vec` without zeroizing. Upstream fixed in PR #2001 (not in this fork). Fix: zeroize `out` before returning `Err`.
3. **C3 tag comparison not constant-time by construction — Low, CONFIRMED (`bcmp` at opt-level=z), exploitability SPECULATIVE.** `pke/decrypting.rs:217` `if cipher.c3 != u`. At x86_64 opt-level 3 it compiled to a full 32-byte SIMD compare (no early exit); at `opt-level=z` the function calls `bcmp` (byte-wise on embedded libcs). Fix: `subtle::ConstantTimeEq`. (Upstream #2001 did this.)
4. **No all-zero-t rejection; empty C2 accepted — Low (conformance), CONFIRMED.** GB/T 32918.4 B4 / draft-shen-sm2-ecdsa-02 require error when t is all zeros; only encryption checks (`encrypting.rs:212`). Repro: k=22 gives `t[0]=0`, `C2 = plaintext`, `decrypt=Ok([65])`; `empty C2: decrypt=Ok([])` while `encrypt(empty)` errors. Upstream issue #2028 open. Fix: reject empty C2; reject all-zero t in constant time, combined with the tag result.
5. **`d = n−1` accepted — Low, CONFIRMED.** `dsa/signing.rs:81`, `251-252`. SM2 restricts dA to [1, n−2] since signing needs (1+d)⁻¹. Import succeeds, `try_sign` always fails, infallible `sign()` panics (`signature-3.0.0/src/signer.rs:16`); with public key −G verification no longer depends on s (s=1,2,12345 all verify for r=99, e = r − x([−r]G)). Fix: reject d = n−1 in `from_nonzero_scalar`.
6. **Secrets not zeroized — Low (code reading).** No `Drop`/`zeroize` in `sm2/src`; `SigningKey` (`signing.rs:53`) and `DecryptingKey` hold `Copy` `NonZeroScalar`; signing k, (1+d)⁻¹, PKE k and shared point never wiped.

Informational: no signing retry on r = 0 / r + k = n / s = 0 (returns error; TODO at `signing.rs:234`; probability ~2⁻²⁵⁶); KDF counter is `i32` (`pke.rs:373`); compressed C1 decrypts identically to uncompressed (ciphertexts not unique); `DerSignature` parses r = 0 and r = n (conversion rejects); bigint-backend doctest build issue (rustdoc flags).

## Verified safe
- Signing: e = SM3(ZA‖M) (`verifying.rs:124`, `signing.rs:172`); k from RFC 6979 with HMAC-SM3 and rejection sampling to [1, n−1] (unbiased); randomized signing adds 32 RNG bytes (`signing.rs:135`); r, r + k, s per spec (`signing.rs:245-257`); zero s rejected; (1+d)⁻¹ recomputed per signature with fiat Bernstein–Yang fixed-iteration inversion (no `invert_vartime` on secrets); [k]G via the CT basepoint table (`primeorder/src/tables/basepoint.rs:82`).
- Verification: r/s = 0, = n, 0xff…ff rejected at parse (`dsa.rs:94-101`); r + s = n rejected (`verifying.rs:156`); infinity check before `to_affine` (`verifying.rs:166-171`), regression test passes both backends; prehash lengths 31/33 rejected; (r, −s) rejected.
- ZA/IDs: lengths 0, 1, 8191 accepted; ≥ 8192 cleanly rejected, no u16 wrap or panic (`distid.rs:22-26`); field order and 32-byte BE encodings match an independent ZA.
- PKE: k nonzero rejection-sampled (`encrypting.rs:191`); all-zero retry works on encryption (`:212`); empty input rejected (`:182`); C1 on-curve check, identity/off-curve/(0,0) rejected (`pke.rs:131-143`, `:327`); DER path builds only uncompressed points; compact 05 and hybrid 06 rejected; C1C3C2 default, C1C2C3 supported; truncated input length-checked (`pke.rs:127`); fuzz run no panics.
- DER signatures: trailing data, extra INTEGER, padded/negative INTEGER, long-form/indefinite length, empty INTEGER, 33-byte r all rejected.
- Arithmetic: p ≡ 3 and n ≡ 3 (mod 4); `sqrt` delegates to crypto-bigint; scalar ops and `is_odd` match Python on both backends; canonical decoding rejects n.
- Key agreement (GB/T 32918.3) not implemented.

## Open questions
Timing of the tag compare on embedded targets; other `Debug` impls printing secrets (bign key types); prehash APIs skip ZA binding (document); PKE without `alloc` untested; no dudect timing on signing.
