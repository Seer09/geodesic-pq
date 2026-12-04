# Toy-scale analysis of the Sigma construction (G2 gate)

Status: experiment harness promoted to `analysis/toy/` with attribution.
This document records the design of the experiment and the measured results.
Nothing here is a security proof.

## 1. Why a toy

The Sigma layer is a class-group-action KEM. At CSIDH-512 size the group's
order is far too large to enumerate, so three questions can only be answered
in a small model:

1. does the two-pass action really act as a group action (identity,
   commutativity, inverses, closure)?
2. does the action's orbit have the size the theory predicts (the class
   number), i.e. is the action free and transitive on the set we use?
3. how far is the uniform-box exponent distribution from uniform on the
   class group (RQ2)?

The toy uses the *unmodified* reference action code path (two-pass CSIDH),
only with a small prime field and a small prime set.

## 2. Parameters

Chosen by search over small `p = 4*prod(primes) - 1` with `p === 3 (mod 4)`
prime and a class number large enough to be interesting but small enough to
enumerate:

| parameter | value |
|---|---|
| primes | 3, 5, 7, 11, 13, 37 |
| p | 2222219 |
| p + 1 | 4 * 555555 = 2222220 |
| class number h(-4p) | 2865 (= 3 * 5 * 191) |
| h(-p) | 955 |
| 4*sqrt(p) | 5960 |
| field element | one uint64, plain (R = 1) representation |
| secret key | 74 digits, of which the first 6 are used |

`p+1` is exactly `4 * product(primes)`, so the reference validator's
supersingularity check and the two-pass action apply without modification.
The 74-digit secret layout is kept identical to the real implementation so
packing/decoding code is exercised too (unused digits are zero).

Verification of the class number: counted reduced primitive binary quadratic
forms of discriminant -4p by brute force (independent of the action), and
cross-checked against the BFS orbit size (section 4).

## 3. Harness

`analysis/toy/` contains:

- `csidh.c/h`, `mont.c/h`, `ui.c/h`, `fp.h`, `params.h`, `rng.h` from the
  public-domain CSIDH reference (see `REFERENCE_LICENSE.txt`), adapted to
  MSVC and to a plain-u64 field (`toyfp.cpp` replaces the reference `fp`
  layer);
- `toyd.cpp`: the experiment driver;
- `toytime.cpp`: action timing.

The Python scripts used to search parameters and verify class numbers were
kept in a local scratch area and are not shipped.

Build in a **Developer PowerShell for VS 2022**, from `analysis/toy`:

```text
if not exist buildobj mkdir buildobj
cl /nologo /std:c++20 /MD /W4 /EHsc /D_CRT_SECURE_NO_WARNINGS /I . \
   /Tp csidh.c /Tp mont.c /Tp ui.c /Tp toyfp.cpp /Tp toyd.cpp \
   /Fo:buildobj\ /Fe:buildobj\toyd.exe
```

## 4. Results

Run: `analysis/toy/buildobj/toyd.exe` (Release, MSVC 19.51, one
thread; 966 s wall clock, dominated by the radius-5 enumeration). Output is
reproduced verbatim below, annotated.

```text
[toy] p=2222219 h_class=2865
[toy] action identity=1
[toy] action commutative=1
[toy] action inverse=1
[toy] csidh(valid)=1 match=1
[toy] validate A=1:0 A=2:0 A=p:0
[toy] orbit size=2865 h_class=2865 match=1 actions=34380 4894.1ms
[toy] mitm depth=1 trials=20 wins=0   approx_actions=6240  47.5ms
[toy] mitm depth=2 trials=20 wins=7   approx_actions=40800 465.9ms
[toy] mitm depth=3 trials=3  wins=3   approx_actions=27144 443.8ms
[toy] box r=1 size=729      distinct=677  delta=0.763700 coll=52         uniform_coll=92.6       96.4ms
[toy] box r=2 size=15625    distinct=2865 delta=0.104966 coll=37641      uniform_coll=42604.7    4265.1ms
[toy] box r=5 size=1771561  distinct=2865 delta=0.003589 coll=546875712  uniform_coll=547718430.2 966684.0ms
[toy] ok=1
```

### 4.1 The action is a free transitive group action

The full-orbit BFS from `E0` under all 12 generators closes after exactly
**2865** curves, equal to the independently computed proper class number
`h(-4p)` (reduced primitive forms only; the naive count without the
primitivity condition gives 3820 = h(-4p) + h(-p), which is the trap that
motivated the independent cross-check). Identity, commutativity, inverses and
`csidh()`'s own validation all hold; `A = 1` (ordinary), `A = 2` (singular)
and `A = p` (out of range) are rejected. So the toy set is a torsor under
`Cl(O)`, which is the property the KEM's security argument assumes.

### 4.2 Meet-in-the-middle key recovery

The generic collision attack finds the secret whenever its search balls
overlap. At depth 3 (both sides ~377 nodes) it wins 3/3; depth 2 wins 7/20 -
consistent with random box secrets whose depth-2 balls usually do not meet -
and depth 1 wins 0/20. The harness therefore does find keys when a key is
findable; it is a working negative/positive control, not a strawman.

### 4.3 The exponent box is far from uniform (RQ2)

Exact enumeration of every vector in the uniform box `[-r, r]^6`, comparing
the induced distribution on the 2865 classes with the uniform distribution
(statistical distance `delta`, collision count vs the uniform prediction):

| r | box size | box/h | distinct classes | delta | collisions | uniform collisions |
|---|---|---|---|---|---|---|
| 1 | 729 | 0.25 | 677 | 0.764 | 52 | 92.6 |
| 2 | 15 625 | 5.45 | 2 865 | 0.105 | 37 641 | 42 605 |
| 5 | 1 771 561 | 618 | 2 865 | 0.0036 | 546 875 712 | 547 718 430 |

Interpretation: the box is a measurable source of non-uniformity until it is
hundreds of times larger than the group; at `box/h ~ 5` (the closest toy
analogue of CSIDH-512, where `11^74 / h ~ 4`) the statistical distance is
about 0.1 and the collision count is 12% below uniform. The CSIDH-512
sampling problem is therefore real, not cosmetic: keys sampled from the box
leak information about the sampled exponent, and no proof of near-uniformity
exists for the real parameters. This is why RQ2 remains open and why the
Sigma layer stays LAB.

Timing note: the 1.77M-action box enumeration reports 966.7 s (0.55 ms per
box action, including the per-result map update); BFS single-digit steps cost
about 0.14 ms each. The standalone `toytime.exe` measurement on this machine
is 0.35 ms for a full-box exponent, so these three numbers are the same order
and are quoted as raw measurements rather than normalised.

## 5. Interpretation

- If the BFS orbit size equals the independently counted class number and
  the orbit is closed under the generators, the action is a free transitive
  group action on the toy set - the property the KEM assumes.
- Meet-in-the-middle recovery at depth d is the generic collision attack on
  the action; it tells us the toy harness can actually find keys, so a
  negative result elsewhere would be meaningful.
- The box-distribution distance is the toy model of RQ2: as the box grows
  relative to the class number, the induced distribution approaches uniform;
  at ratios close to the CSIDH-512 ratio (11^74 / h ~ 4) the distance is
  measurable, which is why the real-parameter sampling problem stays open.

## 6. Attribution

The adapted CSIDH reference sources are public domain (LICENSE file in the
reference distribution, https://csidh.isogeny.org/). The toy driver, field
adapter and parameter search scripts are this repository's own work.
