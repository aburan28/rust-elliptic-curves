<!--
target repository: RustCrypto/elliptic-curves
channel: PRIVATE security advisory: https://github.com/RustCrypto/elliptic-curves/security/advisories/new
suggested severity: Medium
audit finding ids: D-F3
-->
# ed448-goldilocks: Decaf448 affine coordinates expose the coset representative (ECDH mismatch, 1-bit scalar leak)

**Affected:** `ed448-goldilocks` 0.14.0-pre.15, `Decaf448` (RustCrypto/elliptic-curves `master` @ 42d76c2 (p521 v0.14.1, 2026-12)).

Decaf points are equivalence classes. `DecafPoint` equality is correct, but `DecafAffinePoint` (`decaf/affine.rs`) compares raw `x, y`, and its `AffineCoordinates` impl returns a representative's coordinate. Because `Decaf448: CurveArithmetic`, the generic `elliptic_curve::ecdh::diffie_hellman` uses `x()` of whichever representative the arithmetic produced as the shared secret.

Measured over 200 random points:
```
P vs decode(encode P):  DecafPoint == 200/200      DecafAffinePoint == 105/200
ECDH shared x equal (both sides): 135/200
```
A peer that sends an encoding decoding to `bG + (0, -1)` observes whether the victim's `x(k * B)` matches its own exactly: it does iff `k` is even. Over 500 trials the parity of the victim's scalar was recovered 500/500 times. Each key-confirmation round therefore leaks one bit of a static scalar.

**Fix options:** canonicalise (encode -> decode) before `x()`, `y()` and affine equality; or do not implement `AffineCoordinates` / generic ECDH for `Decaf448` and document that only the encoding is a group element. Not fixed in the fork; this needs a design decision.
