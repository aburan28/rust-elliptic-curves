<!--
target repository: RustCrypto/elliptic-curves
channel: PRIVATE security advisory: https://github.com/RustCrypto/elliptic-curves/security/advisories/new
suggested severity: Medium
audit finding ids: D-F10 (Elligator, from_coordinates, torsion)
-->
# ed448-goldilocks: from_coordinates accepts the order-4 point (1,0) (generic ECDH yields zero); Elligator returns off-curve (0,0); scalar mul drops torsion

**Affected:** `ed448-goldilocks` 0.14.0-pre.15 (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

1. **`AffinePoint::from_coordinates`** (`edwards/affine.rs`) checks only the curve equation, so it accepts the order-4 point `(1, 0)` and junk in byte 56. `PublicKey<Ed448>::from_affine` accepts it and `elliptic_curve::ecdh` with it returns an all-zero shared secret. The byte decoder rejects torsion; the coordinate constructor must too (check `is_torsion_free()` and canonical encodings).

2. **Elligator map** (`edwards/affine.rs`, ~line 101) has no zero-denominator handling: for `u in {0, +1, -1}` it returns the off-curve point `(0, 0)`, which then absorbs everything under addition (`(0,0) + G == (0,0)`). Inputs `u = 0, ±1` are reachable from `hash_to_curve` with probability ~2^-446 per hash but trivially by direct callers of `map_to_curve`/`elligator`. RFC 9380 §6.8.2 requires the exceptional case to map to a defined point.

3. **`EdwardsPoint::scalar_mul`** divides the scalar by 4 and multiplies through the 4-isogeny, which drops any torsion component: `(G + T) * 1 == G`. This contradicts `PrimeGroup`/`Group` semantics for points with torsion (which `from_coordinates` currently admits) and silently changes results compared with `mul_vartime` paths that do not go through the isogeny.

**Fixes:** torsion and canonicality checks in `from_coordinates`; RFC 9380 exceptional-case handling in the Elligator map (constant-time select of the defined output); either reject torsion at every constructor so the isogeny trick is sound, or document that `EdwardsPoint` is the prime-order quotient. Not fixed in the fork.
