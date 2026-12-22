# ecdlp-lab — implementation spec (read fully before coding)

Standalone crate (NOT a member of the parent workspace; add `exclude = ["ecdlp-lab"]`
to the root Cargo.toml's `[workspace]` and give `ecdlp-lab/Cargo.toml` its own empty
`[workspace]` table). Edition 2021, **no external dependencies**. Binary + library.
Deterministic: every random choice comes from a seeded `SplitMix64`/xorshift PRNG whose
seed is a CLI flag and is echoed into every output file. Must build warning-free with
`cargo build --release` and pass `cargo test --release`.

## 1. Arithmetic
- `ZN`: residues mod N < 2^126 stored as u128. `mulmod` must be correct for N up to 2^126
  (products overflow u128): implement a double-width mulmod (64-bit limb schoolbook + reduction,
  or shift-and-add fallback). Fast path for N < 2^63 using u128 products.
- `inv` via extended Euclid when gcd=1; return `None` otherwise. `pow`.
- Hensel: `sqrt_mod_p` (Tonelli–Shanks, p odd) and `sqrt_lift(y0, c, p, m)` lifting a square root
  of `c` from mod p to mod p^m (Newton: y <- y - (y^2 - c)/(2y)).

## 2. Curves (short Weierstrass y^2 = x^3 + b, j = 0, over Z/p^m)
- Points: projective (X:Y:Z) over Z/p^m. Use the Renes–Costello–Batina 2016 **complete**
  addition formulas for a = 0 (Algorithm 7/8/9 of eprint 2015/1060). These are polynomial
  identities valid over any ring; the output is a valid point over Z/p^m because its reduction
  mod p is a valid point. Identity = (0:1:0). Scalar mul by u128 (double-and-add).
- Normalization to affine when Z is a unit mod p; `is_identity` iff Z ≡ 0 mod p^m AND X ≡ 0 mod p^m
  (after projective normalisation: compare X*Z2 == X2*Z etc. for equality — implement
  `eq` by cross-multiplication).
- Curve search (`cm`): for a target bit size, find prime p ≡ 1 (mod 3). Write 4p = L^2 + 27M^2 by
  brute force over M (p ≤ 2^44). Candidate traces t ∈ {±L, ±(L+9M)/2, ±(L−9M)/2} (if (L+9M)
  odd, use (L±9M) with 4p = L^2+27M^2 ⇒ L ≡ M mod 2, so (L±9M)/2 integral). Candidate orders
  n_i = p + 1 − t_i. For random b ∈ F_p^*, find which n_i kills two random points; accept the
  curve if that n is prime and n ≠ p and n ∤ p^k − 1 for k ≤ 20 (embedding degree > 20).
  Record (p, b, n, t). Prime test: deterministic Miller–Rabin for u64 (bases 2,3,5,7,11,13,17,
  19,23,29,31,37 cover < 3.3e24).

## 3. Torsion (canonical) lift
Given P = (x0,y0) ∈ E(F_p), modulus p^m:
1. Lift: x̃ = x0 (as integer), ỹ = sqrt_lift(y0, x̃^3 + b, p, m). P̃ ∈ E(Z/p^m).
2. c = (p^{m−1})^{-1} mod n.  P̂ = [c · p^{m−1}] P̃.  (Kills the formal-group component.)
3. Return affine P̂ = (x̂, ŷ) mod p^m.
Provide `witt1(P) = ((x̂ − x0)/p) mod p` (second Witt coordinate of x̂, m = 2), and
`padic_log_unit(u, p, m)`: Iwasawa log of a unit u mod p^m: z = u^{p−1} − 1 (∈ pZ), log(1+z) =
Σ_{j≥1} (−1)^{j+1} z^j / j, truncated at j = m+2 (valid while m+2 < p), then divide by (p−1).
Return `log(u)/p mod p^{m−1}` as integer. Define
`f_x(P) = padic_log_unit(x̂^12)`, `f_y(P) = padic_log_unit(ŷ^12)`.

## 4. Experiments (each a CLI subcommand writing CSV to `results/` + a stdout summary)
E1 `lift-check --seed S --count 20 --bits 14..20 --m 2,3,4`:
   for each curve and m: random P, random k; compute P̂, Q̂ for Q = kP. Assert exactly:
   (a) [n]P̂ == identity in E(Z/p^m); (b) Q̂ == [k]P̂; (c) canonicity: redo P̂ from a *different*
   initial lift x̃' = x0 + p·r (random r, re-Hensel y) and assert same P̂; (d) [p^{m−1}]-image of
   P̃ − P̂ is identity (formal component killed). Write pass/fail rows.
E2 `witt-stats --seed S --bits 20`: one curve with n ≈ 2^20. For ALL a ∈ [1,n): compute
   P_a = aP (incrementally, affine over F_p), its torsion lift mod p^2, and the three canonical
   functions g ∈ {witt1, f_x, f_y} (f_* with m = 3, reduce to mod p). Report, for each g:
   - uniformity χ² over 64 equal bins of g/p (df 63; report statistic and whether < 82.5 (p≈.05));
   - lag-1 serial correlation of g(aP) sequence;
   - Pearson correlation between a and g(aP);
   - mutual information (bits) between (a mod 4) and bin(g) with 16 bins, vs a shuffled baseline
     (shuffle g, recompute) — report both.
   Also save the raw (a, witt1, f_x, f_y) table as CSV.
E3 `near-pairs --seed S --bits 20 --B 1024 --samples 200000`: same curve. Sample pairs
   (R, S=R−jP) with j uniform in [1,B] (group A) and j uniform in [1,n) (group B). Compute
   d = (witt1(R) − witt1(S)) mod p and likewise for f_x. Two-sample χ² over 32 bins between A
   and B. Report statistic (df 31; threshold 44.99 at 5%).
E4 `rho --seed S --bits 20,24,28,32 --trials 100`: Pollard rho with a 32-adding walk
   (R_i = R + c_j P + d_j Q by hash of x mod 32), Brent cycle detection, affine F_p arithmetic
   (p < 2^63 so u128 products suffice). Verify k each trial. Record iterations per trial; report
   mean / sqrt(pi*n/2) with 95% CI (over trials), per bit size. CSV with all trials.
E5 `embedding --seed S --bits 20 --count 50`: for 50 curves report ord_n(p) (multiplicative
   order of p mod n, computed by factoring n−1 by trial division — n < 2^44 — and standard
   order algorithm) and the ratio ord_n(p)/(n−1). Summarize min/median.

## 5. Tests (`cargo test`)
- mulmod against a slow reference for random inputs incl. N near 2^126.
- Tonelli–Shanks + Hensel lift correctness.
- Group law: associativity, commutativity, [n]P = O for a known small curve (e.g. p = 1009:
  compute n by the CM method and cross-check by brute-force point counting).
- Torsion lift properties (E1 assertions) on one small curve.

## 6. Output
`results/*.csv` with a header comment line `# seed=...,args=...`. `RESULTS.md` summarizing every
experiment in tables, with the exact commands used. Keep the code commented at the level of
"why", especially around the lift step. No panics on bad CLI input: print usage and exit 2.
