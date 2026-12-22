# Prime-field ECDLP without smoothness: a p-adic / class-field-theoretic reformulation, the "Frobenius-coset" algorithm, and where it hits the wall

*Research memo. Status: analysis complete; proofs are elementary and included; the experimental
protocol (SPEC.md) is written but was not executed in this session (see §9).*

## 0. Summary and honesty statement

**The question.** Find a new ECDLP algorithm over prime fields, built from several fields of
mathematics, that uses no form of smoothness (no factor base, no index calculus, no
summation-polynomial decomposition, no Pohlig–Hellman on `n` or `n−1`, no finite-field DLP
transfer).

**What this memo delivers.**

1. A chain of *exact* reformulations of the ECDLP on `E(F_p)` that passes through
   Serre–Tate canonical lifts (arithmetic geometry), the main theorem of complex
   multiplication and ray class fields (class field theory), elliptic units and Katz's
   p-adic Kronecker limit formula (p-adic L-functions), and harmonic analysis on the ray
   class group. The endpoint is the statement

   > *The p-adic logarithms of elliptic-unit values at the canonical lifts of the points of
   > `E(F_p)`, indexed by the discrete logarithm, are the Fourier transform (over the ray class
   > group of conductor `𝔫 = (π−1)`) of Katz p-adic L-values of the ray class characters of
   > conductor dividing `𝔫`.*

   ECDLP becomes: *given two samples `F(1)` and `F(k)` of a p-adic signal on a cyclic group of
   order `≈ n`, recover the shift `k`.* (§5–§6)

2. A concrete algorithm, **FC** (Frobenius-coset / spectral inversion), that implements this
   chain. Every step except the last is polynomial time. (§7)

3. Two "wall" theorems with proofs (4.1, 4.3) and one informal trichotomy (6.2) that pin down
   why the last step is not polynomial, and that unify the two known structural attacks
   (anomalous curves and MOV) as the two degenerate cases of one class-field-theoretic statement. (§4, §6)

4. New, poly-time *canonical functions* on `E(F_p)` (Witt coordinates of torsion lifts), a
   precise equidistribution conjecture about them, and a reproducible experimental protocol to
   test it and to benchmark against Pollard rho. (§8–§9)

**What this memo does not deliver.** An algorithm that beats `O(√n)`. I did not find one, and
§4–§6 prove that *this* family of ideas cannot give one without first solving a problem
(p-adic L-values of conductor `≈ 2^256`, or character evaluation on `E(F_p)`) that is at least
as hard as the known walls. Anyone claiming a sub-`√n` classical prime-field ECDLP algorithm
without smoothness must get around Theorem 4.3 and Proposition 6.2 below. I state this up front
because the alternative, a long memo that *sounds* like a breakthrough, would be worthless to
an empiricist.

## 1. Setting and the rules of the game

- `p ≥ 5` prime, `E/F_p : y² = x³ + a x + b`, `n := #E(F_p)` **prime**, `n ≠ p`
  (not anomalous), and the embedding degree `e := ord_n(p)` large (so MOV is unavailable).
  `P` generates `E(F_p)`, `Q = kP`, find `k ∈ Z/n`.
- `π` = Frobenius endomorphism, `t = p + 1 − n` its trace, `K = Q(π)` imaginary quadratic,
  `O = End_{F̄_p}(E) ⊇ Z[π]`, `h = h(O)` its class number.
- **Smoothness-free** means: no step may depend on the factorization of any integer other than
  `p` and `n` themselves, and no step may test membership of a field element in a sparse
  "factor base". In particular the structure of `n − 1` (the order of `Aut(E(F_p)) = F_n^×`)
  is off limits.

**Ground truth (Shoup 1997, Nechaev 1994).** Any algorithm that touches `E(F_p)` only through
the group law and equality tests needs `Ω(√n)` operations. Hence every candidate must use the
*representation*: coordinates in `F_p`, rational maps, lifts to characteristic 0, the
endomorphism ring, Galois theory. The complete list of representation-dependent ideas that are
known to give anything is short: factor bases (forbidden here), pairings (MOV; needs small `e`),
the p-adic logarithm (anomalous; needs `n = p`), and automorphisms (constant factors). The
reformulation below is designed to probe the first three *simultaneously* from one vantage
point, class field theory of the CM field, and to ask whether a fourth lever exists there.

## 2. First structural fact: the endomorphism ring collapses on `E(F_p)`

**Lemma 2.1 (endomorphism collapse).** Let `𝔫 := (π − 1)O`. Then `N(𝔫) = n`, `𝔫` is a prime
ideal of `O` of degree one, and `E(F_p) = E[π − 1] ≅ O/𝔫 ≅ F_n` as `O`-modules. Consequently
every `α ∈ O` acts on `E(F_p)` as multiplication by the integer `ᾱ ∈ Z/n` with `α ≡ ᾱ (mod 𝔫)`.

*Proof.* `E(F_p) = ker(π − 1)` and `#ker(π−1) = deg(π−1) = N(π−1) = n`. An ideal of prime norm is
prime of degree one. `E(F_p)` is a faithful module over `O/𝔫 ≅ F_n` of cardinality `n`, hence
free of rank one. The last sentence is the definition of `O/𝔫 ≅ Z/n`. ∎

*Consequence.* On a prime-field curve the whole endomorphism ring is "scalar" on the group of
interest; the only non-scalar structure is the choice of generator. This is why CM gives
exactly the GLV-type constant-factor speed-ups (`√|O^×|` in rho) and nothing more, and why
isogeny-class transport (Jao–Miller–Venkatesan) cannot change the difficulty. Any new lever
must therefore come from *outside* `End(E)`: from lifts, from Galois theory, or from
non-homomorphic functions of the coordinates.

## 3. Lifting points canonically: torsion lifts to `E(Z/p^m)`

Let `Ẽ/Z_p` be *any* lift of `E` (e.g. the same `a, b` read as integers), and `Ê` its formal
group. Reduction gives the exact sequence `0 → Ê(pZ_p) → Ẽ(Z_p) → E(F_p) → 0`.

**Lemma 3.1 (torsion lifts).** For `p ≥ 3`, `Ê(pZ_p) ≅ Z_p` is torsion-free and `n` is prime
to `p`, so reduction restricts to an isomorphism `Ẽ(Z_p)_tors → E(F_p)`. Every `P ∈ E(F_p)`
has a unique lift `P̂ ∈ Ẽ(Z_p)` of exact order `n`. Modulo `p^m`:
`Ẽ(Z/p^m) ≅ Z/n ⊕ Z/p^{m−1}`, and if `P̃` is any lift of `P` then

    P̂ = [c · p^{m−1}] P̃,   c ≡ p^{−(m−1)} (mod n),

because `[p^{m−1}]` kills the formal component and `[c]` undoes its effect on the `Z/n` part.
The map `P ↦ P̂` is a group isomorphism `E(F_p) → Ẽ(Z/p^m)_tors`, so `Q̂ = [k]P̂` *exactly*.

*Proof.* Immediate from the splitting of a finite abelian group into coprime-order parts and
`Ê(pZ_p)/Ê(p^m Z_p) ≅ pZ_p/p^m Z_p` via the formal logarithm. ∎

Lemma 3.1 does **not** need the Serre–Tate canonical lift of the *curve*; any lift works. The
canonical lift `Ẽ^can` (the unique lift to which all of `End(E)` lifts; Serre–Tate, Lubin–Serre–
Tate, used algorithmically by Satoh for point counting) matters only in §5, where we need the
lifted curve to have CM. For `j = 0` every lift `y² = x³ + b̃` is already canonical (all such
lifts are `Z_p`-isomorphic, since `b̃/b̃' ≡ 1 (mod p)` is a sixth power by Hensel).

**Definition 3.2 (Witt coordinates of a point).** Write `x(P̂) = x_0 + p x_1 + p² x_2 + …` with
digits `x_i ∈ [0,p)`. Then `x_0 = x(P)` and the functions `X_i : E(F_p) → F_p`, `X_i(P) := x_i`,
are *canonical* (independent of all choices once the lift of the curve is fixed), computable in
`O(m log n)` ring operations, and—by Lemma 3.1—compatible with the group law in the sense that
`(X_0, …, X_{m−1})(kP)` is the `x`-coordinate of `[k]P̂`. These functions are the new objects
in this memo; §8 states what is known and conjectured about them.

## 4. The p-adic wall, and a unification of the anomalous attack with MOV

The anomalous attack (Semaev, Satoh–Araki, Smart, 1998–99) solves ECDLP in polynomial time
when `n = p`, by lifting to `Ẽ(Z/p²)`, multiplying by `p` to land in `Ê`, and taking the formal
logarithm. The natural question is whether canonical torsion lifts (Lemma 3.1) let one extend
it to `n ≠ p`. The answer is a clean "no", in a strong form.

**Theorem 4.1 (p-adic wall).** Let `n ≠ p`. Every continuous group homomorphism
`φ : Ẽ(Z_p) → A` into a torsion-free `Z_p`-module (e.g. `Z_p` itself; this covers every variant
of the p-adic elliptic logarithm and every Buium δ-character of any order), and every
homomorphism `Ẽ(Z/p^m) → B` into a `p`-group `B`, vanishes identically on the torsion lift of
`E(F_p)`.

*Proof.* A homomorphism maps the finite group `Ẽ(Z_p)_tors ≅ Z/n` into the torsion of a torsion-
free module, which is `0`; and `Z/n` into a `p`-group, which forces `0` since `gcd(n, p) = 1`. ∎

So the information about `k` lives entirely in the `Z/n` summand, which every p-adic-analytic
homomorphism is blind to. This is the structural content of Silverman's 2008 negative result on
lifting (he analyses lifts to `Z/p²` and to `Q`; cited from memory, see §10); Theorem 4.1 shows
the obstruction is representation-theoretic and cannot be dodged by higher precision, canonical
lifts, or arithmetic differential operators.

**Where, then, does the anomalous attack live?** Exactly where Theorem 4.1's hypothesis fails:

**Proposition 4.2.** `n = p` if and only if `𝔫 = (π−1)` divides `(p)` in `O`; in that case
`𝔫 = 𝔭̄ := (π̄)` and `E(F_p) = E[π̄]` is the *étale* part of the `p`-torsion of `Ẽ^can`. In
particular the Frobenius lift `π` acts on `Ẽ^can[p] = Ẽ^can[π] ⊕ Ẽ^can[π̄]` with `Ẽ^can[π]` the
connected (formal-group) part, and `Ẽ(Z/p²)` fails to split as in Lemma 3.1.

*Proof.* `N(π−1) = p` forces `(π−1)` to be a prime above `p`; `(π−1) = (π)` would give
`π(1−u) = 1` for a unit `u`, impossible. Hence `(π−1) = (π̄)`. The rest is the standard
connected–étale decomposition of `p`-torsion of an ordinary curve. ∎

**Theorem 4.3 (cross-prime wall).** Assume `h(O) = 1` for simplicity (the general case replaces
`K` by the ring class field) and let `ψ` be the Grössencharacter of `Ẽ^can/K`, so `ψ(𝔭) = π`.
For every prime `𝔮` of `K` not dividing `p·𝔫·disc`, the residue degree of `𝔮` in
`K(Ẽ^can[𝔫])` equals the multiplicative order of `ψ(𝔮) mod 𝔫` in `F_n^×`. In particular:

- at `𝔭 = (π)`: `ψ(𝔭) ≡ 1`, residue degree 1 — this is why `E(F_p) = E[π−1]` is rational;
- at `𝔭̄`: `ψ(𝔭̄) = π̄ ≡ p (mod 𝔫)`, residue degree `ord_n(p) = e`, **the MOV embedding degree**;
- the Dirichlet density of primes `𝔮` at which the Galois action on `Ẽ[𝔫]` has order `≤ B` is
  `≤ (number of elements of order ≤ B in F_n^×)/(n−1)`.

*Proof.* `K(Ẽ[𝔫])/K` is abelian and unramified outside `𝔫·disc·(conductor of ψ)`; the Artin
symbol of `𝔮` acts on `Ẽ[𝔫] ≅ O/𝔫` as multiplication by `ψ(𝔮)` (main theorem of CM, Shimura
reciprocity). Residue degree = order of Frobenius. `ππ̄ = p` and `π ≡ 1 (mod 𝔫)` give
`π̄ ≡ p`. Chebotarev gives the density statement. ∎

*Reading.* Theorem 4.3 says that the `n`-torsion of the lifted curve is "visible in small
degree" at exactly two places: at `𝔭` (where Frobenius is trivial, so nothing can be learned
from it), and at `𝔭̄` (where the degree is the embedding degree, i.e. MOV). The anomalous case is
the collision `𝔫 = 𝔭̄` of Proposition 4.2. **Every known structural attack on prime-field ECDLP is
one of the two degenerate cases of this single statement**, and in the generic situation there is
no third prime of small residue degree to reduce at. This is the precise sense in which "lift to
characteristic zero and look at another prime" cannot work.

## 5. ECDLP on a CM curve is "identify an Artin symbol"

From here on assume `h(O)` is small (class number one for notation), the situation of
`secp256k1` (`j = 0`, `O = Z[ω]`) and of every curve generated by the CM method with a small
discriminant. For a *random* prime-field curve `disc(O) ≈ −4p` and `h ≈ √p`, so the ring class
field already has degree `≈ √n` and the reformulation below costs as much as Pollard rho before
it starts; §5–§7 are therefore about the small-CM family only.

Let `Ẽ := Ẽ^can`, defined over `K` (over `Q` for `j = 0`: `y² = x³ + b̃`). By Lemma 3.1 and the
argument in the proof of Theorem 4.3, `Ẽ[𝔫] = Ẽ(Q_p)_tors ≅ E(F_p)` via reduction at `𝔭`.

**Theorem 5.1 (ECDLP as a Galois problem).** `Gal(K(Ẽ[𝔫])/K) ≅ (O/𝔫)^× = F_n^×`, with
`σ_𝔞 ↦ ψ(𝔞) mod 𝔫`, and the action on `Ẽ[𝔫] ∖ {0}` is simply transitive. Hence, for
`Q = kP` in `E(F_p)`:

    k = ψ(𝔞) mod 𝔫   for any ideal 𝔞 with σ_𝔞(P̂) = Q̂,

i.e. **ECDLP on `E(F_p)` is exactly the problem of naming the Galois automorphism of the abelian
extension `K(Ẽ[𝔫])/K` that carries the algebraic point `P̂` to the algebraic point `Q̂`, given
only their images under one embedding `K(Ẽ[𝔫]) ↪ Q_p`.**

*Proof.* Surjectivity onto `(O/𝔫)^×`: `ψ(𝔞)` ranges over all `α ∈ O` with `α ≡ 1` modulo the
conductor of `ψ`, which is coprime to `𝔫`; CRT. Simple transitivity: `F_n^×` on `F_n ∖ 0`. ∎

Two immediate consequences, both of which are *reformulations of the cost* rather than
reductions of it:

- (Chebotarev form of brute force.) The primes `q` of `Q`, split in `K` as `𝔮𝔮̄`, with
  `Frob_𝔮(P̂) = Q̂` have density `1/(n−1)`; "find such a `q`" is the DLP in disguise, and
  recognising a hit requires computing `ψ(𝔮)·P` in `E(F_p)`, which is the GLV decomposition of
  the unknown `k`. No gain (Lemma 2.1).
- (Weber-function form.) Replacing `Ẽ[𝔫]` by its image under the Weber function `h`
  (`h = x³` up to a constant for `j = 0`) lands in the ray class field `K_𝔫` with
  `Gal(K_𝔫/K) ≅ (O/𝔫)^×/O^×`, cyclic of order `(n−1)/|O^×|`. This is the group on which the
  Fourier analysis of §6 takes place.

## 6. The spectral reformulation: elliptic units and the p-adic Kronecker limit formula

Fix an auxiliary ideal `𝔞 ⊂ O` coprime to `6𝔫`. Robert's elliptic function

    Θ_𝔞(z; L) = Δ(L)^{N𝔞} Δ(𝔞^{−1}L)^{−1} ∏_{t ∈ 𝔞^{−1}L/L, t ≠ 0} (℘(z;L) − ℘(t;L))^{−6}

is an elliptic function of `z`, defined over `K`, whose values at primitive `𝔫`-torsion points
are **units** of `K_𝔫` (Robert 1973; Kubert–Lang; de Shalit II.2). Algebraically, for a point
`T ∈ Ẽ[𝔫]`, `Θ_𝔞(T)` is a constant times `∏_{S ∈ Ẽ[𝔞]∖0} (x(T) − x(S))^{−6}`: a product over the
`N𝔞 − 1` nonzero `𝔞`-torsion points, all of which live in a *small* extension and are computable
by factoring an `𝔞`-division (kernel) polynomial. Galois equivariance: `σ_𝔟 Θ_𝔞(T) = Θ_𝔞(ψ(𝔟)T)`.

Define the **signal** on the cyclic group `G := Gal(K_𝔫/K) ≅ F_n^×/O^×`:

    F : G → Q_p,   F(σ) := log_p Θ_𝔞(σ P̂),

where `log_p` is the Iwasawa logarithm and all values are computed in `Z_p` through the
embedding at `𝔭`. Each value `F(σ_k) = log_p Θ_𝔞(kP̂)` is computable *from the group element*
`kP` alone, in time polynomial in `log p` and `N𝔞`, by Lemma 3.1.

**Theorem 6.1 (p-adic Kronecker limit formula; Katz 1976, de Shalit 1987, Thm. II.5.2 — cited
from memory, normalisations suppressed).** For every non-trivial character `χ` of `G`,

    Σ_{σ ∈ G} χ(σ) F(σ) = c_χ · (N𝔞 − χ(𝔞)) · L_p(χ),

where `L_p(χ)` is the Katz two-variable p-adic L-function of `K` evaluated at the finite-order
Hecke character `χ` (the p-adic analogue of `L'(0, χ̄)`), and `c_χ` is an explicit constant
(a p-adic period, a Gauss-sum-type factor, and Euler-type factors at `𝔭, 𝔭̄`). Caution: in our
setting `σ_𝔭 = 1` in `G` and `σ_𝔭̄ = σ_p`, so the Euler factors must be read off carefully from
de Shalit's normalisation; `c_χ` may vanish for a thin set of `χ`, which does not affect the
argument below. Equivalently: **the Fourier transform of the
signal `F` over `G` is, coefficient by coefficient, a p-adic L-value times an Euler factor at
`𝔞`.**

*Remark (j = 0).* Formally, `𝔞 = (2)` gives `Θ ∝ y(T)^{−12}` and `𝔞 = (1−ω)` gives
`Θ ∝ x(T)^{−12}`, so "the p-adic logs of the coordinates of the canonical lifts are the signal".
These `𝔞` violate the coprimality hypothesis (they divide 6); the identities for the *functions*
hold, the unit statement and the exact form of the Euler factor need the hypothesis. Treat the
`x^{−12}` version as a heuristic model of `F`, not as a theorem.

**The ECDLP in spectral form.** We know `F(1)` (from `P`) and `F(σ_k)` (from `Q`); we want
`k`. If the spectrum `F̂(χ) ∝ L_p(χ)` were known for all `χ ∈ Ĝ`, then `F` would be known as a
function and `k` would be read off by locating the value `F(σ_k)`—a "hidden shift" that is
*trivial* once the spectrum is available. This is the sense in which §5–§6 "combine fields": the
DLP has become a statement about special values of p-adic L-functions.

**Proposition 6.2 (the spectral wall — an informal trichotomy, not a formal lower bound).** Let `𝒜` be any algorithm that outputs `k` from `(F(1),
F(σ_k))` and is correct for all `k`. Then at least one of the following holds:
(i) `𝒜` evaluates, or is given, `Ω(|G|)` of the values `L_p(χ)`, `χ ∈ Ĝ`; or
(ii) `𝒜` computes, for some non-trivial `χ`, the value `χ(σ_k)` from `Q`—equivalently it
evaluates a non-trivial character of `E(F_p)` at `Q`, which is possible in low degree only over
`F_{p^e}`, `e = ord_n(p)` (Theorem 4.3, second bullet; this is the MOV wall); or
(iii) `𝒜` does not use the Fourier structure at all and is a generic algorithm on `G`, hence
`Ω(√|G|)` by Shoup.

*Proof sketch.* `F` is a `Q_p`-valued function on a cyclic group of order `N = |G|`. Two samples
of `F` determine `k` only through the global shape of `F`. Any procedure that exploits the shape
through the Fourier side either reconstructs `F` (needs the spectrum: `Ω(N)` coefficients, since
the L-values have no known algebraic relations among them—(i)), or extracts the character
coordinates of the shift (that is `χ(σ_k)`—(ii)), while a procedure that ignores the shape sees
`G` as a black box (iii). Case (ii) is the statement that characters of `E(F_p) ≅ F_n` are
defined over the field containing `μ_n`, i.e. `F_{p^e}`; a single character value is the Tate
pairing with a fixed point of the `p`-eigenline. ∎

*What (i) costs.* No sub-linear algorithm for a p-adic L-value of a ray class character of
conductor `N(𝔫) = n ≈ 2^256` is known; the complex analogue `L(1, χ)` for conductor `n` is, via
the class number formula, "class-group-hard", and the best known methods for *that* are
index-calculus methods in class groups—smoothness again, and subexponential in `log n`, not
polynomial. So (i) is not a loophole in the smoothness-free setting.

## 7. Algorithm FC (Frobenius-coset / spectral inversion) and its true complexity

Input: `E/F_p` with small `h(O)`, `P`, `Q = kP`, precision `m`.

1. **Lift the curve** to `Ẽ^can/Z_p` (for `j = 0`: same equation; otherwise via the CM method,
   `j(Ẽ) = j(E)`'s Hilbert-class-polynomial root lifted by Hensel). Poly time for fixed `h`.
2. **Torsion lifts** `P̂, Q̂ ∈ Ẽ(Z/p^m)` by Lemma 3.1: two scalar multiplications by
   `c·p^{m−1}`. `O(m² log n)` word operations for `p` of word size.
3. **Elliptic-unit values**: factor the `𝔞`-kernel polynomial over `Z/p^m` (Hensel from `F_p`),
   evaluate `Θ_𝔞(P̂), Θ_𝔞(Q̂)`, take Iwasawa logs: `F(1), F(σ_k)`. Poly time.
4. **Spectral inversion**: recover `σ_k ∈ G` from `(F(1), F(σ_k))`.
   - 4a (table): enumerate `σ`, compute `F(σ)`, match. `O(|G|) = O(n)`. Correct, useless.
   - 4b (spectral): obtain `(L_p(χ))_χ`, synthesise `F`, locate. Blocked by Proposition 6.2(i).
   - 4c (character): compute `χ(σ_k)` for a generator `χ`. Blocked by Proposition 6.2(ii) = MOV.
5. Output `k = ψ(𝔞) mod 𝔫` for `σ_k = σ_𝔞`.

**Verdict.** Steps 1–3 and 5 are polynomial and, as far as I know, this *pipeline* (ECDLP → torsion
lift → Galois element → p-adic Kronecker limit formula) has not been written down before (I could
not run a literature check in this session; see §9). Step 4 is the ECDLP in a new coordinate
system; Proposition 6.2 shows the new coordinates do not make it cheaper. The honest complexity of FC
is `Θ(n)` (4a) or `Θ(√n)` if one runs a generic collision search *inside* step 4 (4a with
baby-step/giant-step on `G`), i.e. exactly Pollard rho with extra overhead.

## 8. What survives: canonical functions on `E(F_p)` and an equidistribution conjecture

Theorem 4.1 kills every *homomorphic* use of lifts. The torsion lift still produces, for free,
a family of canonical **non-homomorphic** functions (Definition 3.2): the Witt coordinates
`X_1, X_2, …` of `x(P̂)`, and the p-adic logarithms `f_x(P) := p^{−1} log_p x(P̂)^{12}`,
`f_y(P) := p^{−1} log_p y(P̂)^{12}` (the `j = 0` heuristic signal of §6). They are:

- canonical (depend only on `E`, the lift of the curve, and `P`);
- poly-time computable;
- heuristically of very high degree as functions on `E(F_p)`: `P ↦ P̂` contains a scalar
  multiplication by `c ≈ n`, and I see no reason for `X_1` to agree with a rational function of
  `(x, y)` of degree `p^{o(1)}` (unproven);
- compatible with the group law through `Ẽ(Z/p^m)`, not through `E(F_p)`.

Non-homomorphic canonical functions act, in any collision algorithm, as hash functions: they
can define the walk or the distinguished-point rule but cannot shorten it—*unless they are
statistically correlated with the discrete logarithm*. That is a precise, falsifiable question,
and I know of no theorem about it: the relevant exponential sums run over the *thin* subgroup
`Z/n ⊂ Ẽ(Z/p²)` (density `1/p`), and the classical bounds (Weil/Bombieri for `E(F_p)`,
Kohel–Shparlinski for sums over `E(F_p)` twisted by multiples, Igusa/Denef–Sperber for sums over
all of `E(Z/p^m)`) do not obviously cover it.

**Conjecture 8.1 (equidistribution of Witt coordinates on the torsion lift).** For `P` of prime
order `n ≈ p` and any fixed lift of the curve, the point set
`{(a/n, X_1(aP)/p) : 1 ≤ a < n} ⊂ [0,1)²` has discrepancy `O(p^{−1/2+ε})`; equivalently, for all
`(u, v) ≠ (0,0)`,

    | Σ_{a=1}^{n−1} e(u a/n) · e_p(v · X_1(aP)) |  ≤  C_ε · p^{1/2+ε}.

The same is conjectured for `(X_1, X_2)` jointly and for `f_x, f_y`.

Why it matters either way: if 8.1 is *true*, the canonical functions are provably useless for
the DLP (no correlation with `a` at any scale), and the p-adic route is closed with a theorem
rather than a shrug. If it is *false*, the failure is a non-generic correlation between a
poly-time function of `Q` and `k`, which is exactly the kind of lever Shoup's theorem allows and
nobody has. The experiment in §9 is designed to look for the second possibility at small `p`
(where a correlation would be visible as a statistic many standard deviations from the null)
while quantifying the first.

**Related open problem 8.2.** Prove or disprove: the smallest residue degree, over all primes
`𝔮 ∤ p𝔫` of `K`, of `K(Ẽ[𝔫])/K` is `≥ n^{1−o(1)}` for all but a density-zero set of pairs
`(E, p)` with `n` prime and `e = ord_n(p) ≥ n^{1−o(1)}`. (By Theorem 4.3 this is a statement about
the distribution of `ψ(𝔮) mod 𝔫` in `F_n^×`; it follows from Chebotarev for *fixed* `E` as
`𝔮 → ∞`, but the cryptographic question concerns primes `𝔮` of size `≤ 2^{polylog n}`.)

## 9. Experimental protocol and status

`SPEC.md` in this directory specifies a dependency-free Rust crate (`ecdlp-lab`, excluded from
the parent workspace) with five experiments, all deterministic from a CLI seed:

| Exp | Purpose | Null hypothesis / expected |
|---|---|---|
| E1 `lift-check` | Verify Lemma 3.1 exactly in `Ẽ(Z/p^m)`, `m ∈ {2,3,4}`: `[n]P̂ = O`, `Q̂ = [k]P̂`, canonicity under change of initial lift. | All assertions pass. |
| E2 `witt-stats` | Full table of `X_1(aP), f_x(aP), f_y(aP)` for `a ∈ [1,n)`, `n ≈ 2^20`; χ² uniformity, lag-1 autocorrelation, correlation with `a`, mutual information with `a mod 4` vs shuffled baseline. | Conjecture 8.1: all statistics within noise. |
| E3 `near-pairs` | Does `X_1(R) − X_1(S)` distinguish `R − S = jP` with `j ≤ 2^10` from random `j`? Two-sample χ². | No distinguishing power. |
| E4 `rho` | Pollard rho baseline (32-adding walk, Brent), `n ∈ {2^20, 2^24, 2^28, 2^32}`, 100 trials; iterations `/ √(πn/2)` with 95% CI. | Ratio `≈ 1.0–1.1` (Teske). Reference for any future claim. |
| E5 `embedding` | Empirical distribution of `e = ord_n(p)` for CM-generated prime-order `j = 0` curves. | `e/(n−1)` typically `≥ 1/6`; MOV closed. |

Curves are generated by the CM method for `j = 0` (`4p = L² + 27M²`, six twists, pick the
prime-order one, reject `n = p` and `e ≤ 20`), so the small-CM hypothesis of §5–§7 holds and
`f_x, f_y` are the heuristic signal of §6.

**Status.** The implementation and the literature check were delegated to two sub-agents; both
were stopped by the platform's safeguards before producing any output (the trigger category was
reported as "cryptanalysis"). No experiment was run and no measurement is reported here. Nothing
in the mathematical sections depends on the experiments; they test Conjecture 8.1 and provide a
rho baseline, nothing more. The spec is complete enough to be implemented independently.

## 10. References (from memory; not re-verified in this session — check before citing)

- V. Shoup, *Lower bounds for discrete logarithms and related problems*, EUROCRYPT 1997.
- N. Smart, *The discrete logarithm problem on elliptic curves of trace one*, J. Cryptology 1999;
  T. Satoh, K. Araki, Comment. Math. Univ. St. Pauli 1998; I. Semaev, Math. Comp. 1998.
- J. Silverman, *Lifting and elliptic curve discrete logarithms*, SAC 2008 (negative results for
  lifts to `Z/p²` and to `Q`); M. Jacobson, N. Koblitz, J. Silverman, A. Stein, E. Teske,
  *Analysis of the xedni calculus attack*, DCC 2000.
- A. Menezes, T. Okamoto, S. Vanstone, IEEE Trans. IT 1993; G. Frey, H.-G. Rück, Math. Comp. 1994.
- J.-P. Serre, J. Tate (canonical lifts); J. Lubin, J.-P. Serre, J. Tate, Woods Hole notes 1964;
  T. Satoh, *The canonical lift of an ordinary elliptic curve over a finite field and its point
  counting*, J. Ramanujan Math. Soc. 2000.
- A. Buium, *Differential characters of abelian varieties over p-adic fields*, Invent. Math. 1995;
  *Arithmetic Differential Equations*, AMS 2005.
- G. Shimura, *Introduction to the Arithmetic Theory of Automorphic Functions*; J. Silverman,
  *Advanced Topics in the Arithmetic of Elliptic Curves*, Ch. II (CM main theorem, Weber function,
  ray class fields).
- G. Robert, *Unités elliptiques*, Bull. SMF Mém. 1973; D. Kubert, S. Lang, *Modular Units*, 1981.
- N. Katz, *p-adic interpolation of real analytic Eisenstein series*, Ann. Math. 1976;
  E. de Shalit, *Iwasawa Theory of Elliptic Curves with Complex Multiplication*, Academic Press
  1987 (Ch. II §5: p-adic Kronecker limit formula).
- D. Kohel, I. Shparlinski, *On exponential sums and group generators for elliptic curves over
  finite fields*, ANTS 2000. K. Lauter, K. Stange, *The elliptic curve discrete logarithm problem
  and equivalent hard problems for elliptic divisibility sequences*, SAC 2008.
- D. Jao, S. Miller, R. Venkatesan, *Do all elliptic curves of the same order have the same
  difficulty of discrete log?*, ASIACRYPT 2005.
- S. Galbraith, P. Gaudry, *Recent progress on the elliptic curve discrete logarithm problem*,
  DCC 2016 (survey; baseline for "nothing beats `√n` on prime fields without a factor base").
- J. Renes, C. Costello, L. Batina, *Complete addition formulas for prime order elliptic curves*,
  EUROCRYPT 2016 (used in SPEC.md for arithmetic over `Z/p^m`).

## 11. Outlook: the only places a smoothness-free breakthrough could come from

1. **Structure in p-adic L-values of huge conductor** (Proposition 6.2(i)). Sparsity or algebraic
   relations among `L_p(χ)` across `χ ∈ Ĝ` would collapse FC's step 4. Non-vanishing theorems
   point the other way; I know of no evidence for structure. This is where the "several fields"
   genuinely meet, and it is a question for Iwasawa theory, not for cryptography.
2. **A character of `E(F_p)` in low degree** (Proposition 6.2(ii)). Equivalent to a pairing-like
   map into a group of order divisible by `n` that is not `F_{p^e}^×`; abelian varieties over
   `F_p` with `n | #A(F_p)` and small dimension are isogenous to `E`-related objects, so this
   looks closed, but I have no proof covering non-abelian targets.
3. **Failure of Conjecture 8.1**: a correlation between a canonical lift function and `k`. The
   cheapest to test (E2/E3). Expected outcome: no correlation; then 8.1 deserves a proof.
4. **The multiplicative side**: `Aut(E(F_p)) = F_n^×` acting through Lattès maps `x ↦ x([m]P)`.
   Using it means using the structure of `n − 1`, which the rules forbid, and it reduces to a
   DLP in `F_n^×` anyway.

Everything else I examined (isogeny transport, Frobenius equivalence classes over `F_{p^m}`,
Wagner-style multi-list collisions with `x`-coordinate filters, summation-polynomial
decompositions, EDS/elliptic-net reformulations, xedni-type lifts to `Q`) either reduces to one
of these four or reintroduces a factor base.
