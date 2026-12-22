# Upstream issue drafts

One file per report, ready to paste. Each file starts with an HTML comment naming the target repository, the channel, a suggested severity and the audit finding ids; the first heading is the suggested title and the rest is the body.

**Channel rule (from the RustCrypto `SECURITY.md`):** anything exploitable goes through the repository's *private security advisory* form, not a public issue, and the maintainers ask for at least 90 days before public disclosure. The `private-*` files are classified that way; the `public-*` files are correctness or hardening items that are safe to file as ordinary issues. Reclassify as you see fit before filing.

Private advisory forms: [elliptic-curves](https://github.com/RustCrypto/elliptic-curves/security/advisories/new), [signatures](https://github.com/RustCrypto/signatures/security/advisories/new), [traits](https://github.com/RustCrypto/traits/security/advisories/new).
Public issue forms: [elliptic-curves](https://github.com/RustCrypto/elliptic-curves/issues/new), [signatures](https://github.com/RustCrypto/signatures/issues/new), [traits](https://github.com/RustCrypto/traits/issues/new), [formats](https://github.com/RustCrypto/formats/issues/new).

**Reporting through CERT/CC instead of the project:** `cert/CERT-VINCE-submission.md` holds field-by-field answers for the CERT/CC Vulnerability Reporting Form (https://www.kb.cert.org/vuls/vulcoordrequest/) covering the nine exploitable items, and `cert/CERT-attachment.md` is the single attachment the form allows. CERT/CC forwards coordinated reports to the vendor and lets the reporter withhold only their contact details; its standard disclosure window is 45 days.

`file.sh` in this directory files them with your own `gh` login: run it without arguments for a dry run, then `./file.sh --go` (optionally `--repo OWNER/NAME`, `--private-only`, `--public-only`). Private drafts go through the repository's private vulnerability report endpoint, public ones through `gh issue create`; `filed.log` records each result so a re-run never files twice.

Fixes referenced as "implemented in the fork" are in https://github.com/aburan28/rust-elliptic-curves/pull/2 (commit `77f7f62`). Note that the fork PR is public, so the fixed items are already visible there; the private channel is still the right one for first contact with the maintainers.

Already tracked upstream (do not duplicate): RustCrypto/elliptic-curves#2028 (sm2 all-zero KDF output / empty C2); RUSTSEC-2026-0662 (P-521 nonce reuse, fixed in `ecdsa` 0.17.1 / `p521` 0.14.1).

| File | Repository | Channel | Severity | Audit ids | Title |
|---|---|---|---|---|---|
| `private-ec-01-x448-low-order-bypass-and-ladder.md` | RustCrypto/elliptic-curves | PRIVATE security advisory | High | D-F1, D-F2 | x448 / ed448-goldilocks: low-order check bypassed by non-canonical u (p, p+1); Montgomery ladder returns [k+1]P for odd k |
| `private-ec-02-ed448-canonicality.md` | RustCrypto/elliptic-curves | PRIVATE security advisory | Medium | D-F4, D-F5, D-F6, D-F8, D-F10 (IDENTITY) | ed448-goldilocks: non-canonical scalar and point encodings accepted; Reduce impls wrong; into_subgroup returns 4P |
| `private-ec-03-decaf448-affine-coset-leak.md` | RustCrypto/elliptic-curves | PRIVATE security advisory | Medium | D-F3 | ed448-goldilocks: Decaf448 affine coordinates expose the coset representative (ECDH mismatch, 1-bit scalar leak) |
| `private-ec-04-sm2-debug-leak-and-key-range.md` | RustCrypto/elliptic-curves | PRIVATE security advisory | High if logged / Low | E-1, E-5, E-6 | sm2: DecryptingKey Debug prints the private scalar; d = n-1 accepted and makes sign() panic; no zeroization |
| `private-ec-05-ed448-point-validation-gaps.md` | RustCrypto/elliptic-curves | PRIVATE security advisory | Medium | D-F10 (Elligator, from_coordinates, torsion) | ed448-goldilocks: from_coordinates accepts the order-4 point (1,0) (generic ECDH yields zero); Elligator returns off-curve (0,0); scalar mul drops torsion |
| `private-sig-01-ecdsa-empty-prehash.md` | RustCrypto/signatures | PRIVATE security advisory | Medium | C-F2, F-F5 | ecdsa 0.17: minimum prehash length removed; empty/short prehash gives z = 0 and a keyless forgery verifies |
| `private-sig-02-ecdsa-recovery-high-s.md` | RustCrypto/signatures | PRIVATE security advisory | Medium | C-F1 | ecdsa 0.17: public-key recovery accepts high-S signatures (regression from 0.16) |
| `private-sig-03-ecdsa-p224-recovery-wrong-key.md` | RustCrypto/signatures | PRIVATE security advisory | Low-Medium | F-F3 | ecdsa: P-224 public-key recovery returns a wrong key without error on 64-bit targets |
| `private-traits-01-ecdh-identity.md` | RustCrypto/traits | PRIVATE security advisory | Low-Medium | A-F3, A-F5 | elliptic-curve: ecdh::diffie_hellman accepts the identity AffinePoint and returns an all-zero secret; NonIdentity::from_bytes_unchecked is a safe fn that yields an identity PublicKey |
| `public-ec-01-bignp256-compressed-parity.md` | RustCrypto/elliptic-curves | public issue | Medium (silent corruption) | A-F1 | bignp256: compressed SEC1 points decode to -P about half the time (parity bit taken from the wrong end of a little-endian y) |
| `public-ec-02-k256-fieldelement-primefield-contract.md` | RustCrypto/elliptic-curves | public issue | Medium for generic consumers | C-F3 | k256: FieldElement implements PrimeField but violates it in release builds ((a+b)-b != a, sqrt_ratio panics on an unnormalised zero) |
| `public-ec-03-bignp256-hash-secret-to-curve-truncation.md` | RustCrypto/elliptic-curves | public issue | Medium (misuse-prone API) | F-F2, F-F8 (from_scalars) | bignp256: hash_secret_to_curve silently truncates input to 32 bytes; Signature::from_scalars drops the upper 16 bytes of s0 |
| `public-ec-04-p521-is-odd-non-canonical.md` | RustCrypto/elliptic-curves | public issue | Low | F-F7 | p521: FieldElement::is_odd reads a non-canonical limb; sgn0 / map_to_curve wrong for u ≡ 0 (mod p) |
| `public-ec-05-ed448-hardening.md` | RustCrypto/elliptic-curves | public issue | Low | D-F7, D-F10 | ed448-goldilocks / x448 hardening: SecretKey<Ed448> panics, to_edwards is todo!(), prehash bound ineffective, EphemeralSecret is Clone and reusable, Decaf448 endianness default |
| `public-ec-06-k256-schnorr-debug-only-checks.md` | RustCrypto/elliptic-curves | public issue | Low | C-F4, C-F5, C-F6 | k256 Schnorr: verify-after-sign only under debug_assertions; masked key left on the stack; Signer::sign hashes the message undocumented |
| `public-ec-07-wnaf-scalar-nonbyte-widths.md` | RustCrypto/elliptic-curves | public issue | Low | F-F8 (wnaf) | wnaf: WnafScalar::from_le_bytes silently wrong when NUM_BITS is not a multiple of 8 and high bits are set |
| `public-ec-08-hash2curve-hash-to-scalar-L.md` | RustCrypto/elliptic-curves | public issue | Low | F-F8 (hash2curve) | hash2curve: hash_to_scalar lets the caller pick L, allowing biased scalars |
| `public-formats-01-sec1-compact-tag-and-le-parity.md` | RustCrypto/formats | public issue | Low | A-F2, C-F6, F-F8, A-F1 (root cause) | sec1: non-standard compact tag 0x05 always accepted; compressed-point parity taken from the last byte (wrong for little-endian field encodings) |
| `public-sig-01-ecdsa-from-str-panic.md` | RustCrypto/signatures | public issue | Medium (DoS) | F-F1 | ecdsa: Signature::from_str panics on non-ASCII input |
| `public-sig-02-ecdsa-nonce-stack-residue.md` | RustCrypto/signatures | public issue | Low | C-F4 | ecdsa: per-signature nonce and k_inv are Copy temporaries left on the stack |
| `public-traits-01-sec1-identity-panics-and-short-keys.md` | RustCrypto/traits | public issue | Low | A-F4, F-F6 | elliptic-curve: to_compressed_point/to_uncompressed_point panic on the identity; SecretKey::from_slice accepts short keys |
