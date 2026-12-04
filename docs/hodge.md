# On π and the homotopical/algebraic-geometry ingredient

This note records how the project's fourth stated ingredient -
"homotopical, use algebraic geometry" and "use randomised pi" - is honoured
without pretending that exotic mathematics buys security.

## 1. Where algebraic geometry is real

The Sigma layer is genuine algebraic geometry: supersingular elliptic
curves, their endomorphism rings, the ideal class group action of `Cl(O)` on
the supersingular set, and isogeny evaluation via Velu's formulas. The
attack analysis in [sigma.md](sigma.md) and [toy.md](toy.md) is stated in
those terms (GAIP/CSSDA, class numbers, orbit sizes). Nothing in this layer
is vibes.

## 2. Where π is, and is not

The randomised π / BPP table (4 MiB, SHA-256-pinned) is a **provenance**
artifact, planned for a later milestone. It may appear as a derivation
label in test vectors and documentation so that artifacts are traceable to a
single published constant.

It is explicitly **not**:

- an entropy source (keys are always from `BCryptGenRandom` or the pinned
  ACVP seeds);
- mixed into any KDF or hash input in a security-relevant way;
- a substitute for a security reduction.

Version 0.1.0 ships the generator, not the table. `src/core/pi.cpp` evaluates
the BPP series in fixed point and emits the first n hexadecimal digits of pi
(n \u2264 4096); the CLI exposes it as `geodesic pi <count> [out]` and the test
suite compares 200 digits against an independent Python `decimal`
computation (`tests/vectors/pi_hex.txt`). The full 4 MiB SHA-256-pinned
artifact remains a later milestone; when it lands it will be produced by this
checked-in generator and reviewed like any other constant. The generator
never lives in a key path.

## 3. Where "homotopical" is a stretch

The project does not claim to use homotopy theory as a hardness assumption.
The word survives in the plan because the class group action can be described
as a "homotopical" action of a group on a set of curves; that description
is explanatory, not cryptographic. Reviewers should read every use of
"homotopical" as "group action", and every security claim as resting on a
standard assumption (Module-LWE for Lambda, CSIDH/GAIP for Sigma).

## 4. Manifolds and quantum-faithful framing

The "manifolds" ingredient is implemented where it is real: curves over
finite fields and their moduli are the geometric objects the Sigma layer
operates on; the Montgomery x-line is the quotient by the involution used in
the ladder. There is no smooth-manifold cryptography in v0.1.0, and none is
claimed.

## 5. The rule

If a mathematical object appears in this repository, it is either (a) part
of a standardised primitive, (b) part of a tested algorithm whose security
is explicitly unverified and labelled LAB, or (c) provenance/documentation.
There is no fourth category.
