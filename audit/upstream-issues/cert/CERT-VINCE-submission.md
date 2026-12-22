# CERT/CC vulnerability report: field-by-field answers

Paste these into the CERT/CC Vulnerability Reporting Form at https://www.kb.cert.org/vuls/vulcoordrequest/ (reached from https://www.kb.cert.org/vuls/report/ via "Begin a Report"). A VINCE account is optional; with one you can follow the case at https://kb.cert.org/vince/. Field numbering follows the form as of 2026-12-22. Character counts are within the form's 20,000-character limits (Q13 4173, Q14 2059, Q15 1400, Q16 765). Upload `CERT-attachment.md` from this directory as the one file the form allows.

> **Before you submit, three facts the answers below rely on.**
> 1. CERT/CC forwards every report it coordinates to the vendor; you can withhold only your contact details (Q27). The maintainers will receive this through CERT/CC.
> 2. The form says reports without vendor-status documentation "may result in your report being treated with low priority or declined", and CERT/CC prioritizes multi-vendor, safety and infrastructure cases. Q1 is answered truthfully as "No", with a neutral reason in Q3.
> 3. The fork is public, so the full details, proof-of-concept code and patches have been public since 2026-12-22. Q17 and Q21 are answered accordingly; CERT/CC's 45-day clock may be shortened for issues that are already public.
>
> Fields marked **[confirm]** are your decisions; everything else is factual and ready to paste. Do not add personal details beyond the contact section.

## Pre-questions

**1. Have you attempted to contact the vendor?** No

**2. Why have you not contacted the vendor directly?** Other

**3. Please explain why you have not been able to contact the vendor.**
The project publishes a private security advisory process at https://github.com/RustCrypto/elliptic-curves/security/advisories/new. The reporter prefers to work through a neutral coordinator rather than directly with the project, and asks CERT/CC to forward the report and handle vendor communication.

**4. Date of First Contact Attempt:** leave blank

**5. Summary of previous vendor communications:** None.

**6. Vendor Name:** RustCrypto (open source organization, https://github.com/RustCrypto)

**7. Do you believe multiple vendors are affected?** No **[confirm]**
Rationale: all vulnerable code belongs to one vendor's libraries (four repositories under the RustCrypto organization). Downstream products that bundle these crates inherit the defects, but they are not independently vulnerable vendors in the sense of the form. If you prefer to answer Yes, list "RustCrypto" and note "downstream consumers of the ecdsa, elliptic-curve, x448, ed448-goldilocks and sm2 crates".

**9. What is the name of the affected product or software?**
RustCrypto elliptic-curve libraries for Rust: x448, ed448-goldilocks, sm2 (repository RustCrypto/elliptic-curves); ecdsa (RustCrypto/signatures); elliptic-curve (RustCrypto/traits)

**10. What version number of the product or software is affected?**
x448 0.14.0-pre.12; ed448-goldilocks 0.14.0-pre.15; sm2 0.14.0; ecdsa 0.17.0 and 0.17.1; elliptic-curve 0.14.3; and the current development branches of each repository as of 2026-12-22 (RustCrypto/elliptic-curves master at commit 42d76c2).

**11. Significant ICS/OT impact?** No

**12. Related to AI/ML systems?** No

## Vulnerability

**13. What is the vulnerability?**

Nine vulnerabilities in the RustCrypto elliptic-curve cryptography libraries for Rust (GitHub organization RustCrypto), found in a source-level security audit of the elliptic-curves workspace and the signatures/traits crates it depends on. Grouped by crate:

1. x448 0.14.0-pre.12 and ed448-goldilocks 0.14.0-pre.15 (RustCrypto/elliptic-curves). The X448 low-order point check compares the raw 56 input bytes against the canonical encodings of u = 0, 1 and p-1, while the Montgomery ladder reduces the input modulo p. The two non-canonical encodings u = p and u = p+1 (the only ones below 2^448) therefore pass the check and behave as 0 and 1: PublicKey::from_bytes accepts them and every Diffie-Hellman API returns an all-zero shared secret with no error. Separately, the Montgomery ladder omits the final conditional swap, so multiplication by any odd scalar returns [k+1]P instead of [k]P (X448 itself clamps scalars even and is unaffected; the public MontgomeryPoint * EdwardsScalar operator is wrong).

2. ed448-goldilocks: Ed448 scalar decoding uses OR where AND is required, so byte 56 of a 57-byte scalar is never checked (256 accepted encodings per scalar). The Reduce<U448> implementation subtracts the group order once although the input may be up to about 4 times the order; Reduce<U896> returns the high half of its input instead of the reduction; Reduce<ScalarBytes<Ed448>> panics on every 57-byte input. Point decompression accepts y >= p, non-zero padding bits in the last byte (128 encodings per point) and x = 0 with the sign bit set, all of which RFC 8032 section 5.2.3 requires to be rejected. CofactorGroup::into_subgroup returns 4P instead of the point itself, and CompressedEdwardsY::IDENTITY encodes an order-4 point.

3. ed448-goldilocks, Decaf448: DecafAffinePoint compares raw coordinates and exposes a coset representative's x through the AffineCoordinates trait. Because Decaf448 implements CurveArithmetic, the generic elliptic_curve::ecdh::diffie_hellman uses that representative's x as the shared secret; honest parties disagree in about one third of exchanges, and a peer choosing the representative learns the parity of the victim's static scalar.

4. sm2 0.14.0: the Debug implementation of DecryptingKey prints the private scalar; private keys equal to n-1 are accepted although SM2 restricts d to [1, n-2] (signing then always fails and the infallible Signer::sign panics); no key material or per-operation secret is zeroized.

5. ed448-goldilocks: AffinePoint::from_coordinates checks only the curve equation, so it accepts the order-4 point (1, 0) and arbitrary content in byte 56; PublicKey::from_affine accepts it and generic ECDH with it yields an all-zero secret. The Elligator map has no handling for the exceptional inputs u = 0, +1, -1 and returns the off-curve point (0, 0), which absorbs every point under addition. Scalar multiplication drops any torsion component.

6. ecdsa 0.17.0 and 0.17.1 (RustCrypto/signatures): the minimum prehash length check present in 0.16 was removed. Any prehash length is zero-padded, so an empty prehash gives z = 0, for which a signature valid for every public key can be computed without any private key (r = x(aQ), s = r/a); verify_prehash on an empty or all-zero prehash accepts it.

7. ecdsa 0.17: public-key recovery (recover_from_prehash) no longer rejects high-S signatures when the curve sets NORMALIZE_S, a regression from 0.16, so (r, n-s, v^1) recovers the same signer as (r, s, v).

8. ecdsa 0.17 with elliptic-curve 0.14.3: P-224 public-key recovery on 64-bit targets computes r + n in a 256-bit integer, then truncates to 28 bytes without error, recovering from the wrong x-coordinate and returning a wrong key as a success.

9. elliptic-curve 0.14.3 (RustCrypto/traits): ecdh::diffie_hellman accepts the identity AffinePoint and returns an all-zero shared secret; NonIdentity::from_bytes_unchecked is a safe function that yields an identity-valued PublicKey, violating that type's invariant.

Exact code locations, observed outputs, and fixes for each item are in the attached file. Items 1, 2, 4 and 5 have patches with regression tests on the public branch referenced below.

**14. How does an attacker exploit this vulnerability?**

Items 1, 3, 5 and 9 (Diffie-Hellman): a remote peer sends a crafted public key. For item 1 the encoding u = p or u = p+1 passes X448 key validation and forces the victim's shared secret to a known constant (all zeros) with no error returned. For item 9 the SEC1 encoding 0x00 (the identity) does the same through the generic elliptic-curve ECDH function whenever a protocol parses the peer key as an AffinePoint. For item 5 the point (1, 0) supplied through from_coordinates has the same effect on Ed448. For item 3 a peer selects which coset representative the victim computes and observes whether key confirmation succeeds, which reveals the parity of the victim's static Decaf448 scalar.

Item 2: an attacker supplies non-canonical scalar or point encodings. Each Ed448 scalar has 256 accepted encodings and each public key at least 128, so blocklists, deduplication and consensus rules keyed on encoded bytes are bypassed, and any code that reduces wide values through the Reduce trait obtains wrong scalars.

Item 4: anyone able to read logs or panic messages from an application that formats a DecryptingKey with {:?} obtains the SM2 private key. Importing a key equal to n-1 makes signing panic (denial of service in the key holder's process).

Item 6: an attacker who can cause the verifier to check a signature over an empty or short prehash (for example an empty digest, or a protocol with attacker-controlled prehash length) computes a signature that verifies under any public key without knowing the private key.

Item 7: an attacker holding one valid signature submits its high-S twin, which recovers the same signer; replay or deduplication logic keyed on signature bytes is bypassed.

Item 8: an attacker submits a P-224 signature with recovery id 2 or 3; the library returns a wrong public key as a successful recovery, so applications that trust the recovered key as an identity act on a wrong identity.

Proof-of-concept programs demonstrating each behaviour are in the public audit referenced below; the attachment reproduces their outputs.

**15. What does an attacker gain by exploiting this vulnerability?**

Forced known shared secrets (items 1, 5, 9): confidentiality of the session key with the attacker-controlled peer, and in protocols where the Diffie-Hellman output authenticates a party, impersonation. Item 3: a one-bit leak of a static private scalar plus interoperability failure in about one third of honest exchanges.

Signature verification bypass (item 6): forgery of a signature that verifies under any key for the degenerate message hash z = 0, in protocols where a short or empty prehash can reach the verifier. Signature malleability in recovery (item 7): bypass of replay and deduplication controls, and a divergence between verification and recovery. Wrong recovered keys (item 8): acting on a wrong identity, or failed recovery of honest signatures.

Non-canonical encodings and wrong reductions (item 2): bypass of byte-keyed allow/deny lists, consensus divergence between implementations, and wrong scalar values for callers of the reduction traits.

Private key disclosure through logs (item 4): complete compromise of an SM2 decryption key wherever Debug output is logged; a denial of service for keys equal to n-1; and recoverability of key material from process memory.

These crates are widely used in the Rust ecosystem (the ecdsa and elliptic-curve crates have tens of millions of downloads); the practical exposure of any one product depends on which primitive and API it uses.

**16. How was the vulnerability discovered?**

Manual source review of the RustCrypto elliptic-curves workspace and of the ecdsa, elliptic-curve and sec1 crates it pins, guided by a taxonomy of historical elliptic-curve implementation vulnerabilities; differential testing of every arithmetic and encoding path against independent big-integer reference implementations; negative-corpus testing of every decoder (non-canonical, off-curve, low-order and identity encodings); and Valgrind-based constant-time checking of secret-dependent code paths. Each finding was confirmed with a standalone proof-of-concept program, and regression tests were written for the fixed items (each test observed failing before its fix). The complete report, appendices and proof-of-concept sources are public at the reference below.

**17. Is this vulnerability publicly known?** Yes

**18. Please provide references** (1000-character limit)
https://github.com/aburan28/rust-elliptic-curves/pull/2 : public fork pull request (opened 2026-12-22) carrying the full audit report (audit/REPORT.md), appendices, proof-of-concept sources (audit/poc/) and fix commit 77f7f62 for items 1, 2, 4 and 5. No vulnerability note, CVE or vendor advisory exists for these nine items. Related but separate, already handled by the vendor: RUSTSEC-2026-0662 (ecdsa 0.17.0 / p521 nonce reuse) and RustCrypto/elliptic-curves issue 2028 (sm2 KDF output).

**19. Is there evidence that this vulnerability is being actively exploited?** No

**20. References:** leave blank

**21. Do you plan to publicly disclose this vulnerability yourself?** Yes **[confirm]**

**22. What are your public disclosure plans?** (1000-character limit) **[confirm]**
The technical details are already published in the public fork referenced above as part of a broader audit. No separate publication is planned; the reporter is content for CERT/CC's Vulnerability Note to be the coordinated disclosure and will update the fork's report with the VU# and any CVE IDs when assigned.

**23. Upload a File:** `CERT-attachment.md` (this directory)

## Contact information

**24. Name:** [your name, or an alias] **[confirm]**
**25. Organization:** [leave blank unless reporting for one]
**26. Email address:** [your personal email]
**27. Do you want us to share your contact information with vendors?** No **[confirm]** (CERT/CC then relays any vendor questions to you)
**28. Do you want to be acknowledged by name in any published document about this vulnerability?** [Yes/No] **[confirm]**
**29. Public PGP key:** [optional]
**30. Tracking IDs:** leave blank
**31. Private Comments** (not shared with the vendor):
The reporter does not wish to interact with the project maintainers directly and asks that all vendor communication go through CERT/CC. Ready-to-apply patches with regression tests for items 1, 2, 4 and 5 are in commit 77f7f62 of the referenced branch; the reporter has no objection to the vendor taking them as-is.
**32. CISA Coordination:** unchecked (not ICS/OT, not government systems)

## After submitting

- CERT/CC acknowledges by email and, if it takes the case, assigns a VU# and contacts the vendor; eligible items receive CVE IDs (CERT/CC prefers a vendor CNA to assign; RustCrypto is not a CNA, so CERT/CC or GitHub's CNA would).
- Standard public disclosure is 45 days after the initial report, adjustable by CERT/CC; expect it to be shorter here because the details are already public.
- If CERT/CC declines (possible: single vendor, details already public, vendor has a working advisory process), the fallback is the project's own advisory form, or leaving the public record in the fork as the disclosure.
- The twelve non-exploitable hardening and correctness items (`../public-*.md`) are not CERT/CC material. They can be filed as ordinary issues at any time with `../file.sh --go --public-only`, or left in the public report for anyone to pick up.
