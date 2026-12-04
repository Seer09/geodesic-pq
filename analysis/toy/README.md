# Toy-scale analysis harness for the Sigma (CSIDH) layer

This directory holds the G2-gate experiment: the CSIDH-512 class-group action
run over a small prime field, to check the algebraic claims the Sigma KEM
relies on and to study the exponent-box distribution (RQ2).

## Provenance

`csidh.c/h`, `mont.c/h`, `ui.c/h`, `fp.h`, `params.h`, `rng.h` are adapted
from the public-domain CSIDH reference implementation by Wouter Castryck,
Tanja Lange, Chloe Martindale, Lorenz Panny and Joost Renes
(https://csidh.isogeny.org/). The original public-domain licence is included
as `REFERENCE_LICENSE.txt`. Adaptations: MSVC build fixes (`_umul128` instead
of `__uint128_t`), removal of GCC attributes, a plain-`uint64_t` field
adapter (`toyfp.cpp`, `constants.h`), and an `action_raw()` wrapper used by
the driver. The KEM, encodings and transcript logic are not part of this
harness.

Everything else (`toyd.cpp`, `toytime.cpp`) is original to this
repository. The parameter-search and cross-check scripts used during the
analysis were kept in a local scratch area and are not shipped.

## Toy parameters

| parameter | value |
|---|---|
| primes | 3, 5, 7, 11, 13, 37 |
| p | 2222219 (prime) |
| p + 1 | 4 * 555555 |
| class number h(-4p) | 2865 |
| h(-p) | 955 |
| 4 * sqrt(p) | 5960 |

The field is a single `uint64_t` in plain representation (R = 1); the
Montgomery x-line formulas are representation-independent, so the reference
action runs unmodified. The 74-digit secret layout matches the real
implementation (unused digits zero), so packing/decoding is exercised.

## Build

Open a **Developer PowerShell for VS 2022**, change to this directory, and
run:

```batch
if not exist buildobj mkdir buildobj
cl /nologo /std:c++20 /MD /W4 /EHsc /D_CRT_SECURE_NO_WARNINGS /I . ^
   /Tp csidh.c /Tp mont.c /Tp ui.c /Tp toyfp.cpp /Tp toyd.cpp ^
   /Fo:buildobj\ /Fe:buildobj\toyd.exe
```

(`/Tp` on the `.c` files is required: MSVC compiles them as C++ so the
`_umul128` intrinsics and the C++ driver share one ABI.)

## Run

```batch
buildobj\toyd.exe
```

`toyd.exe` exits 0 iff every check passes. It prints:

- `p`, the independently computed class number, and the two class numbers
  of the discriminant `-4p` vs `-p`;
- action identity / commutativity / inverse and `csidh()` validity checks;
- validation rejections for `A = 1`, `A = 2`, `A = p`;
- the full-orbit BFS size (closure under all 12 generators) vs the class
  number;
- meet-in-the-middle key recovery at BFS depths 1-3;
- exact statistics of the uniform digit box: distinct classes, statistical
  distance from uniform, collisions, compared with the uniform prediction.

Results are written up in `docs/toy.md`.

## Scripts

- `toy_params.py`: search small `p = 4*prod(primes) - 1` parameter sets and
  count reduced primitive forms (class number);
- `toy_search2.py`, `toy_check*.py`: verify candidate parameter sets and the
  orbit/class-number relation;
- `toy_class.py`: independent class-number computation for the chosen `p`.

Python is only used for parameter search and cross-checks; the harness itself
is C++.
