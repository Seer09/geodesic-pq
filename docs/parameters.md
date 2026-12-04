# Parameters and provenance

Version 0.1.0. Every parameter below is either taken verbatim from a
standard or measured in this repository; nothing is tuned by feeling. Where a
number is ours, the measurement command is given.

## 1. ML-KEM-768 (Lambda), FIPS 203

| parameter | value | source |
|---|---|---|
| n | 256 | FIPS 203 Table 2 |
| q | 3329 | FIPS 203 |
| k | 3 | ML-KEM-768 |
| eta1, eta2 | 2, 2 | ML-KEM-768 |
| du, dv | 10, 4 | ML-KEM-768 |
| pk (ek) | 1184 bytes | FIPS 203 |
| sk (dk) | 2400 bytes | FIPS 203 |
| ciphertext | 1088 bytes | FIPS 203 |
| shared secret | 32 bytes | FIPS 203 |
| NTT zeta | 17 | FIPS 203 |
| Montgomery R | 2285 | 2^16 mod q |
| R^-1, QINV, F, Barrett V, R^2 | 169, -3327, 1441, 20159, 1353 | FIPS 203 |

Provenance: implemented from the FIPS 203 final text and cross-checked
byte-exactly against the official NIST ACVP JSON vectors: 25 keyGen, 25
encapsulation, 10 decapsulation, 10 encapsulation-key check and 10
decapsulation-key check cases, all green via `geodesic acvp <prompt>
<expected>` (`tests/vectors/acvp/`, SHA-256 pins in `SOURCE.md`). A further
65 internal known-answer checks cover the same primitives in the unit suite.

## 2. X25519, RFC 7748

| parameter | value | source |
|---|---|---|
| field | 2^255 - 19 | RFC 7748 |
| limbs | 5 x 51 bits | implementation choice, RFC 7748 compatible |
| a24 | 121665 | RFC 7748 |
| scalar | 32 bytes, clamped | RFC 7748 section 5 |
| public value | 32 bytes | RFC 7748 |

Provenance: RFC 7748 test vectors for base and variable-base scalar
multiplication, plus the iterated-1000-times vector; 459 checks including
KATs shared with ML-KEM.

## 3. Symmetric layer

| primitive | parameters | source |
|---|---|---|
| SHA3-256 / SHAKE128 / SHAKE256 | FIPS 202 | SP 800-185 vectors |
| HMAC-SHA3-256 | block 136 bytes, L = 32 | FIPS 198-1 + SHA3-256 |
| HKDF (extract/expand) | hash = SHA3-256, max out 8160 bytes | RFC 5869 |
| ChaCha20 | 20 rounds, 32-bit counter, 12-byte nonce | RFC 8439 |
| Poly1305 | 16-byte tag, 130-bit prime | RFC 8439 |
| AEAD tag | 16 bytes | RFC 8439 |
| PBKDF2-HMAC-SHA3-256 | 100 000 iterations default, dkLen <= 8160 bytes | RFC 8018 |

Provenance: RFC 8439 section 2.8.2 vectors for ChaCha20, Poly1305, AEAD;
FIPS 202 known answers for every hash; HKDF checked against RFC 5869-style
vectors (22 checks). PBKDF2 is RFC 8018 with HMAC-SHA3-256; its vectors in
`tests/test_kdf.cpp` were generated independently with Python's
`hashlib.pbkdf2_hmac("sha3_256", ...)` and are pinned byte-exactly (26 checks).

## 4. Container v1

| parameter | value |
|---|---|
| header | 1140 bytes |
| chunk | 65536 plaintext bytes |
| tag | 16 bytes per chunk |
| salt | 8 bytes |
| nonce | 4 zero bytes || LE64(chunk index) |
| AAD | header || LE64(index) || final bit |
| bound(L) | 1140 + L + (L/65536 + 1)*16 |
| profiles | 0x01 hybrid, 0x02 Sigma LAB (reserved) |

## 5. Sigma (CSIDH-512 LAB)

| parameter | value | source |
|---|---|---|
| p | 4 * prod(primes) - 1 | public-domain CSIDH reference |
| p+1 factorisation | 4 * 3*5*7*...*587 (74 odd primes) | reference `primes[]` |
| field elements | 8 x 64-bit limbs, 64 bytes | this repo |
| secret key | 37 bytes, 74 signed digits in [-5, 5] | this repo (decoder convention) |
| public key / ciphertext | 64 bytes, A-coefficient little-endian | this repo |
| shared secret | 32 bytes | this repo |
| 4 * sqrt(p) | pinned constant | reference |
| action cost | 39.9 ms/op | measured, see section 7 |
| validate cost | 9.0 ms/op | measured, see section 7 |

Provenance: based on the public-domain CSIDH reference implementation of
Castryck-Lange-Martindale-Panny-Renes (https://csidh.isogeny.org/), adapted
to MSVC and this repo's field representation. The exponent packing convention
is documented in `src/sigma/action.h`; it is the one under which the pinned
sample `.sk` files reproduce their `.pk` files. See [sigma.md](sigma.md).

## 6. Entropy and determinism

- Runtime entropy: `BCryptGenRandom` (`src/core/random.cpp`). The library
  fails closed (returns `false`) if the CSPRNG fails.
- Sealed keyfile: the 16-byte salt, 12-byte nonce and all key material come
  from the same CSPRNG; RNG failure aborts the seal instead of writing a file
  under a predictable nonce.
- The Pi/BPP constant (see [hodge.md](hodge.md)) is **provenance only**: it
  is not used as entropy, not mixed into keys, and not required for any
  security claim. The pinned 4 MiB hex table is a test vector, not an input
  to any primitive: it was generated independently by
  `tools/pi_table.py` (GMP/MPFR, two guard widths), verified in full against
  mpmath's binary-splitting computation, and pinned by SHA-256/SHA3-256
  (`tests/vectors/pi_table_4MiB.digests`). The in-library BPP generator is
  capped at 4 096 digits and is likewise never mixed into key material.
- Deterministic entry points exist only for KATs: `*_derand` for ML-KEM and
  hybrid, `sigma::keypair_derand`, `sigma::encaps_derand`. They are marked
  not-for-production in the headers.

## 7. Measured performance (this machine)

Command: `build/vs2022-x64/Release/geodesic_bench.exe` (Release, single thread,
MSVC 19.51, x64; two runs shown where the spread is large).

| operation | ms/op |
|---|---|
| ML-KEM-768 keypair | 0.092 |
| ML-KEM-768 encaps | 0.087 |
| ML-KEM-768 decaps | 0.104 |
| X25519 base | 0.240 |
| X25519 | 0.217 |
| Hybrid keypair / encaps / decaps | 0.270 / 0.512 / 0.316 |
| AEAD seal / open 64 KiB | 0.276 / 0.271 |
| Container seal / open 1 MiB | 8.195 / 5.318 (5-8 ms, I/O bound) |
| Sealed keyfile seal / open (2464-byte SK) | 326 / 346 (0.326 / 0.346 s) |
| Sigma action (512-bit) | 130.1 (108-130 across runs) |
| Sigma validate | 5.507 |
| Sigma KEM keypair / encaps / decaps | 109.0 / 227.7 / 124.9 |

Notes: Sigma encaps includes one action on `pk` and one on `E0`; decaps
recomputes the action and the validation; keypair samples the exponent
through rejection sampling. The spread in the Sigma rows comes from machine
load and thermals across runs; the ML-KEM/X25519 rows are stable to a few
percent. The gap between one action and a whole Sigma encapsulation is the
number of actions involved, not per-step overhead.

The sealed-keyfile row is dominated by PBKDF2: 100 000 HMAC-SHA3-256
iterations cost about 0.32-0.33 s per derivation here, and the ChaCha20-
Poly1305 pass over the 2464-byte key is negligible next to it. Each file stores
its own iteration count, and `keyfile_open` rejects counts above 4 194 304 so a
hostile file cannot force unbounded work; raising the default only affects
newly sealed files. PBKDF2 is a work factor, not memory-hard: a GPU computes
far more HMACs per second than this CPU loop, so offline-guessing resistance
is set by passphrase entropy, not by the iteration count alone.

### Constant-time campaign

`analysis/ct/dudect_driver.cpp` (built as `geodesic_ct`) is a dudect-style
Welch t test: each case alternates two input classes in random order and
times one operation with a lfenced `__rdtsc`, 20 000 samples per class, after
a 128-iteration warmup. The pass threshold is |t| < 10, deliberately looser
than dudect's 4.5 because this is a noisy general-purpose Windows host; a
marked-up cropped |t| (top 1% of each class dropped) is printed as well.

| case | secret input | t, seed 1 | t, seed 7 |
|---|---|---|---|
| ML-KEM-768 decaps | dk_A vs dk_B (ct valid under A) | -0.45 | 2.18 |
| ML-KEM-768 encaps | m vs m with one bit flipped | 1.11 | -0.08 |
| X25519 base | scalar A vs scalar B | -0.28 | 0.26 |
| `ct_memcmp` | 32-byte equal vs one-bit-different | 1.95 | 1.14 |
| Hybrid decaps | sk_A vs sk_B | 0.22 | 0.29 |

No case approached |t| = 10 across the two runs, so no gross secret-dependent
timing difference was detected in the constant-time code. The worst single
number was the cropped decapsulation |t| = 4.96 at seed 1 (uncropped -0.45);
the seed-7 repeat gave 2.20. This is a leak smoke test, not formal
verification, and does not cover the explicitly variable-time Sigma action.

## 8. Kill criteria status

Recorded before implementation; re-evaluated at each gate.

| ID | criterion | status |
|---|---|---|
| KC-1 | Sigma security < 2^128 at G3 | open (research continues until G3) |
| KC-2 | ML-KEM ACVP or FO transform fails | passed (official ACVP green, 80 ML-KEM-768 cases) |
| KC-3 | constant-time Sigma > 50 ms/op | **triggered**: 220-290 ms/op even
variable-time |
| KC-4 | two gates slip more than 4 weeks | open |

KC-3 consequence, applied now rather than at G3: the Sigma layer is
research-only, LAB profile, never on the default path. Its integration into
the container profile byte (0x02) stays reserved and unimplemented. This is
the intended behaviour of the criterion: it was written down before there was
anything to defend.

## 9. Unverified claims (do not cite these as results)

- The CSIDH-512 security level: parameters match the reference and the 512
  label, but no independent security estimate was performed in this repo.
- Constant-time behaviour: the dudect-style campaign in section 7 only
  rules out gross leaks in the shipped constant-time paths; no ctgrind and
  no formal verification has been done, and the Sigma action is explicitly
  variable-time.
- Uniformity of the Sigma exponent box on Cl(O): measured only at toy scale
  (see [toy.md](toy.md)).
- Offline-guessing resistance of sealed keyfiles: the iteration count is
  pinned, but no passphrase-strength policy is enforced and no GPU/ASIC cost
  estimate was performed. Treat the sealed file as protection against a
  stolen disk, not against a weak passphrase.
