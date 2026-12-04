# Sigma: the experimental isogeny KEM

**Status: LAB. Not constant-time, not production, not on the default path.
Security level unverified.** This document records exactly what is built,
what is assumed, and what is measured, so the layer can be attacked or
removed without ambiguity.

## 1. Construction

`E0 : y^2 = x^3 + x` over `F_p`, `p` = 4 * prod(primes) - 1 with the 74
CSIDH-512 primes, `p === 3 (mod 4)` (so E0 is supersingular and the CSIDH
action applies). The class group `Cl(O)` acts freely on the supersingular
curve set.

```text
keypair:
    sk = 37-byte canonical exponent vector a in [-5,5]^74 (derived by
         rejection sampling from SHAKE256, digits uniform in the box)
    pk = [a] * E0            (64-byte A-coefficient, little-endian)

encaps(pk):
    e  <- uniform box [-5,5]^74 (SHAKE256, fresh)
    ct = [e] * E0
    Z  = [e] * pk
    ss = SHA3-256(label || 0x01 || ct || Z)

decaps(sk, ct):
    validate ct is a supersingular curve (and in canonical form)
    Z  = [a] * ct
    ss = SHA3-256(label || 0x01 || ct || Z)

invalid ct or sk:
    ss = SHA3-256(label || 0x02 || ct), return false
```

`label = "GEODESIC-PQ sigma KEM v1 (CSIDH-512 LAB)"`. The transcript hash
binds ct and the shared curve Z, so neither party can substitute a different
ciphertext or curve without changing the secret. The `0x02` rejection secret
is an FO-style implicit rejection: an attacker cannot use decapsulation
success/failure as an oracle, and the rejection value is deterministic in the
ciphertext.

## 2. Encodings (canonical, tested)

- **Field elements**: 8 little-endian 64-bit limbs; parser rejects values
  >= p. The A-coefficient of a Montgomery curve `y^2 = x^3 + A x^2 + x` is
  the only public data.
- **Exponents**: 74 signed digits in [-5, 5], packed two per byte, even
  index in the high nibble. This is the *decoder* convention of the
  public-domain reference implementation, verified: the pinned sample `.sk`
  files reproduce their `.pk` files only under this convention. The
  reference's own packer uses the opposite nibble order, so its packed
  private keys decode to a different exponent; this repository follows the
  decoder because that is what makes the samples coherent (documented in
  `src/sigma/action.h`).
- **Ciphertext/public key**: 64-byte plain little-endian A, *not* the
  Montgomery-multiplied representation the reference stores. Tests verify
  `Mont^-1(raw reference pk) = canonical pk` for all sample vectors.

## 3. Validation

`check_public`/`validate_bytes` reject: `A >= p`, `A = +/-2` (singular),
curves whose order does not divide `p+1`, and curves failing the
`order > 4*sqrt(p)` supersingularity heuristic of the reference validator.
Empirically, `A = 1` (ordinary), `A = 2` (singular) and `A = p` are all
rejected by the test suite.

Validation runs before any secret is used; the rejection secret path is
taken on failure.

## 4. Security discussion (honest version)

- **Problem reduced to**: given `p`, the prime set, `E0`, `pk = [a]E0` and
  `ct = [e]E0`, recover a useful function of `[ae]E0` without `a` or `e`.
  This is the commutative supersingular isogeny Diffie-Hellman (CSIDH)
  problem; the KEM is a hashed Diffie-Hellman in that group.
- **What is known**: classical and quantum complexity is studied in the
  CSIDH literature (e.g. Kuperberg-style and memory-intensive attacks). The
  512-bit parameters here are *not* accompanied by a fresh estimate in this
  repository; treat the level as unverified and below modern NIST
  category 1.
- **RQ1**: the structure of the user-supplied `L` (the prime set is public)
  does not by itself break the action; the hardness is in the action, not in
  hiding the isogeny degrees. The repository keeps `L` explicit so this is
  auditable.
- **RQ2**: encaps and keygen sample exponents uniformly from the box
  `[-5,5]^74`. The box is not a group; its image on `Cl(O)` is near-uniform
  only if `|box| >> h`. At CSIDH-512 sizes `|box| = 11^74` is close to the
  class number, so the induced distribution is *not* uniform and leaks
  information about the sampled exponent. The toy experiment measures this
  at small scale (see [toy.md](toy.md)); at real scale it is a research
  problem (uniform sampling on `Cl(O)` needs a different technique).
- **RQ3**: the container's per-chunk AAD and final-bit binding prevent
  length/truncation tricks on the default profile; the Sigma profile is not
  wired into the container yet.
- **Attack surface measured**: meet-in-the-middle key recovery on the toy
  orbit succeeds at depth 3 in all trials; the orbit BFS matches the
  independently computed class number. That is the expected collision
  attack on the group action at toy scale, not a break of the parameter
  choice.

## 5. Constant-time posture (KC-3)

The action is variable-time: isogeny steps branch on whether kernels are
defined, exponent digits are signed and data-dependent, and the ladder does
not use dummy isogenies. A constant-time version with dummy isogenies is
possible but multiplies the cost; measured cost already is 40-90 ms per
action (220-290 ms per Sigma encapsulation) *variable-time*, far above the
pre-registered 50 ms/op KC-3 threshold. KC-3 is therefore treated as
triggered and the layer stays LAB.

## 6. Provenance

Field arithmetic, Montgomery ladder (`xDBL`, `xADD`, `xDBLADD`, `xMUL`),
isogeny evaluation (`xisog`) and the two-pass action follow the
public-domain CSIDH reference implementation by Wouter Castryck, Tanja Lange,
Chloe Martindale, Lorenz Panny and Joost Renes, distributed with a public
domain LICENSE. The reference sources adapted here live in
`build/scratch/ref/` (clean copy) and `build/scratch/refport/` (MSVC port
used for differential testing). The field representation, KEM construction,
encodings, transcript hashing and rejection logic are this repository's own.

## 7. Open work

- Constant-time action with dummy isogenies, then re-measure against KC-3.
- Uniform (or provably near-uniform) exponent sampling on Cl(O).
- Independent security estimate for the 512-bit parameter set.
- Container profile 0x02 integration with the Sigma KEM once the above
  lands; until then the Sigma profile is CLI-only raw files.
