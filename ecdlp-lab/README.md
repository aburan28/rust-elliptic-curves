# ecdlp-lab

Research notes and an (unimplemented) experimental protocol on the prime-field elliptic curve
discrete logarithm problem without smoothness assumptions.

- `RESEARCH.md` — the memo: canonical torsion lifts, the p-adic wall, the cross-prime wall that
  unifies the anomalous and MOV attacks, the CM / ray-class-field reformulation, the spectral
  (p-adic Kronecker limit formula) reformulation, Algorithm FC and its true complexity, an
  equidistribution conjecture for Witt coordinates of torsion lifts, and an outlook.
- `SPEC.md` — specification of a dependency-free Rust crate implementing five experiments
  (torsion-lift verification, Witt-coordinate statistics, near-pair distinguisher test, Pollard
  rho baseline, embedding-degree survey). Not implemented in this directory yet; see
  `RESEARCH.md` §9 for status.

This directory is intentionally **not** a member of the parent Cargo workspace.
