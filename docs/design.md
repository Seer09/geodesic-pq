# GEODESIC-PQ design

Version 0.1.0. This document describes the shipped construction; the
research questions behind the Sigma layer live in [sigma.md](sigma.md) and
[toy.md](toy.md).

## 1. Goals and non-goals

Goals

1. Post-quantum confidentiality with a conservative, standardised default:
   ML-KEM-768 (FIPS 203) plus X25519, so a break of either component alone
   does not recover the session key.
2. A complete, auditable construction from primitives upwards: no external
   crypto library anywhere in the pipeline, no key material from exotic
   mathematics.
3. One place for every byte format, and tests that pin those formats.
4. An experimental isogeny layer (Sigma) behind its own profile, evaluated
   honestly against pre-registered kill criteria.

Non-goals (explicitly out of scope for v0.1.0): signatures, formal
verification, FIPS 140-3 validation, hardware-backed key storage, QKD as a
requirement, protocol frameworks above the container format.

## 2. Threat model

- The adversary sees all ciphertexts and public keys and may inject, replay,
  truncate and reorder them. Decapsulation is a decryption oracle for
  malformed containers: it must never return a distinguishing error on the
  record path (implicit rejection).
- The adversary may obtain sessions after a static-key compromise only to the
  extent the hybrid construction allows; there is no forward secrecy in the
  v1 container (one-shot file sealing, the hybrid encapsulation is fresh per
  container but the recipient static key is long-lived).
- Timing and microarchitectural adversaries are in scope as *documented
  posture*, not as a claimed guarantee: the ML-KEM/X25519 paths are written
  branch-free where secrets are involved; the Sigma action is not and is
  documented as variable-time.
- Out of scope: attacks on the host OS, memory remanence, power analysis,
  fault injection, backdoored entropy sources.

## 3. Layer map

```text
payload
   |  dem/container.cpp        container v1 framing, 64 KiB chunks
   v
ChaCha20-Poly1305 (RFC 8439, from scratch)   dem/{chacha20,poly1305,aead}.cpp
   ^ per-chunk key from HKDF-SHA3-256(ss, salt)
   |
hybrid KEM                   kem/hybrid.cpp
   |  ss = HKDF-SHA3-256(salt=0, ikm=ss_L||ss_X,
   |                     info=label||ct||pk)
   |
   +-- ML-KEM-768 (FIPS 203)  kem/mlkem.cpp, lat/*
   |     NTT, K-PKE, compression, serialization, sampling
   +-- X25519 (RFC 7748)      ecc/curve25519.cpp

core/  SHA3/SHAKE (FIPS 202), HMAC-SHA3-256, HKDF, CSPRNG wrapper, ct helpers
```

Sigma sits beside the default path, not in it: profile byte 1 = hybrid,
profile byte 2 = Sigma LAB. The CLI carries separate verbs for both; the
shipped library API (`GEODESIC/L3-FAST`) is the hybrid profile.

## 4. Byte formats

### 4.1 Hybrid KEM (kem/hybrid.h)

```text
pk = ek_L (1184) || pk_X (32)                      1216 bytes
sk = dk_L (2400) || xseed (32) || pk_X (32)        2464 bytes
ct = ct_L (1088) || epk_X (32)                     1120 bytes
ss = 32 bytes
```

`hybrid_keypair` samples ML-KEM-768 key material and a 32-byte X25519 seed.
`hybrid_encaps` produces an ML-KEM ciphertext, a fresh X25519 ephemeral
public key, and runs

```text
prk = HKDF-Extract-SHA3-256(salt = 0^32, ikm = ss_L || ss_X)
ss  = HMAC-SHA3-256(prk, label || 0x01 || ct || pk)
```

with `label = "GEODESIC-PQ hybrid KEM v1 (ML-KEM-768 + X25519)"`. Binding
both ciphertexts and both public keys into the KDF transcript is the
dual-PRF construction: a party that can break one component still has to
predict the other component's secret, and re-encapsulation/mismatch attacks
change the transcript.

`hybrid_decaps` performs ML-KEM decapsulation (which uses implicit rejection
internally) and X25519, rejects a zero X25519 result (low-order point),
recomputes the same transcript and returns the shared secret. It returns
false only for a low-order X25519 ciphertext component; ML-KEM failures are
absorbed into a pseudorandom secret.

### 4.2 Container v1 (dem/container.h)

```text
header (1140 bytes)
  magic      8   "GEODESIC"
  version    1   0x01
  profile    1   0x01 = hybrid, 0x02 = Sigma LAB (reserved)
  reserved   2   0x00 0x00
  kem_ct  1120   hybrid ciphertext
  salt       8   per-container HKDF salt
```

Chunks are 65536 plaintext bytes. Ciphertext layout is
`header || chunk_0 || tag_0 || chunk_1 || tag_1 || ... || chunk_n || tag_n`
with a 16-byte Poly1305 tag per chunk; the final chunk may be empty, so a
zero-length plaintext still yields one authenticated chunk.

Per-chunk key: `k = HKDF-SHA3-256(salt, ss)` with info
`"GEODESIC-PQ DEM v1 key"` (single 32-byte block; no per-chunk rekey).
Nonce: `0x00000000 || LE64(chunk_index)`. AAD: `header || LE64(index) ||
final(0/1)`. Binding the header binds the KEM ciphertext and salt to every
chunk; the `final` bit prevents truncation by dropping trailing chunks (the
attacker cannot turn chunk *i* into the final chunk without changing the AAD).

`container_bound(L) = 1140 + L + (L / 65536 + 1) * 16` (returns `SIZE_MAX`
when the arithmetic would overflow).

### 4.3 Sealed secret-key file (dem/keyfile.h)

`geodesic keygen <prefix> --passphrase` stores `<prefix>.sk` encrypted under a
passphrase; plain `keygen` keeps the raw format for scripting.

```text
header (60 bytes)
  magic     11   "GEODESIC-SK"
  version    1   0x01
  iters      4   PBKDF2-HMAC-SHA3-256 iterations, LE32
  salt      16   random
  nonce     12   random
  tag       16   ChaCha20-Poly1305 tag
  ciphertext ...  raw secret key
```

```text
key = PBKDF2-HMAC-SHA3-256(passphrase, salt, iters, 32)      RFC 8018
(ct, tag) = ChaCha20-Poly1305.Seal(key, nonce, A = header[0:44], pt = SK)
```

The default is `iters = 100000` (about 0.33 s on the reference machine; see
[parameters.md](parameters.md)). Opening rejects counts above
`kKeyfileMaxIterations = 4194304`, so a hostile file cannot turn an unlock into
an unbounded CPU burn, and rejects the tag before writing any key bytes. The
iteration count and salt are both in the KDF input and in the AAD, so the
header cannot be edited without failing authentication.

PBKDF2 is a pure work factor, not memory-hard: resistance to offline guessing
is decided by passphrase entropy (use a long random passphrase or a password
manager). The sealed file protects a key at rest on a stolen disk; it does not
turn a weak passphrase into a strong key.

### 4.4 Fingerprints and WireGuard preshared keys (cli)

`geodesic fingerprint <file>` prints `SHA3-256` of the file's bytes; for a
public key this is the value to compare out of band, since the KEM itself is
unauthenticated.

`geodesic preshared-encaps <pk> <ct> <psk>` and `preshared-decaps <sk> <ct>
<psk>` derive a 32-byte WireGuard `PresharedKey` from one hybrid encapsulation:

```text
psk = HKDF-SHA3-256(ikm = ss, salt = empty,
                    info = "GEODESIC-PQ WireGuard preshared key v1" || ct, L = 32)
```

Binding `ct` means the PSK is specific to one encapsulation. WireGuard mixes
the PSK into its handshake KDF, so a later quantum break of the X25519-only
handshake does not recover the recorded session keys. Authentication and the
handshake transcript remain classical; this is a hybrid hardening measure, not
a post-quantum replacement for the transport.

## 5. ML-KEM-768 implementation notes

- Parameters: n = 256, q = 3329, k = 3, eta1 = eta2 = 2, du = 10, dv = 4.
- `A[i][j] = SampleNTT(rho || j || i)`; the matrix is regenerated per
  operation rather than stored, matching FIPS 203 Algorithm 13.
- NTT: 7 layers of butterfly over Z_q with zeta = 17, 256 roots; `basemul`
  keeps the R^-1 factor, so stored `t_hat` is converted with
  `poly_tomont` and `poly_reduce` runs before `poly_basemul`/`invntt_tomont`.
- Key schedule: `(rho, sigma) = G(d || k)`; decapsulation key layout
  `dkPKE (1152) || ek (1184) || H(ek) (32) || z (32) = 2400` bytes.
- FO-transform: `Kbar || r = G(m || H(ek))`, `c = K-PKE.Encrypt(ek, m, r)`,
  `ss = SHA3-256(Kbar || H(c))`; rejection samples `z` and derives a pseudo-
  random secret from the ciphertext (implicit rejection; FIPS 203 section
  7.3). The decapsulation key carries `H(ek)` so the encapsulating key is
  hashed, not the compressed internal form.
- De-randomised entry points (`mlkem768_keypair_derand`,
  `mlkem768_encaps_derand`) exist for KAT generation and are not for
  production sessions.

## 6. X25519 implementation notes

- 5 x 51-bit limbs, `_umul128` accumulation, `a24 = 121665`, branch-free
  conditional swaps; RFC 7748 clamping and top-bit masking.
- Base point 9 for key generation; all 32-byte u-coordinates accepted, the
  all-zero result is rejected by the hybrid layer.

## 7. Error handling and zeroization

- Every public function returns `bool`; no explicit error codes leak through
  the record path. Invalid KEM ciphertexts on the Sigma path produce a
  deterministic implicit-rejection secret plus `false`, exactly as the
  hybrid path absorbs ML-KEM failures.
- Short-lived secrets (shared secrets, PRKs, DEM keys, exponents) are wiped
  with `core::secure_zero` before return. The PUBLIC API does not zero
  caller-owned output buffers on failure unless a function documents it.

## 8. Testing strategy

- **Known-answer tests**: NIST ACVP ML-KEM-768 JSON vectors run verbatim by
  the `acvp` verb (25 keyGen, 25 encapsulation, 10 decapsulation and 20
  key-check cases, pinned with SHA-256 in `tests/vectors/acvp/SOURCE.md`);
  RFC 7748 X25519 vectors; RFC 8439 ChaCha20-Poly1305 vectors; FIPS 202
  SHA3/SHAKE vectors; RFC 5869-style HKDF vectors; CSIDH-512 reference
  `.pk`/`.sk` samples for the toy layer.
- **Cross-checks against independent implementations**: the Sigma field and
  Montgomery ladder were validated against a Python affine oracle
  (byte-exact for every ladder/xisog row); the CSIDH action was validated
  against an independent port of the public-domain reference implementation
  in local development scratch (not shipped).
- **Pinned 4 MiB pi table**: generated by `tools/pi_table.py` (GMP/MPFR at
  two guard widths), verified in full against an independent mpmath
  binary-splitting computation, and pinned by SHA-256/SHA3-256. The in-test
  BPP generator is a provenance artifact only; no key material is derived
  from pi.
- **Leak smoke test**: `analysis/ct/dudect_driver.cpp` runs a dudect-style
  Welch t campaign over ML-KEM decapsulation/encapsulation, X25519,
  `ct_memcmp` and hybrid decapsulation and reports |t| per case; recorded
  runs stay below 10. This is a smoke test, not formal verification.
- **Property tests**: NTT round-trips and multiplication against schoolbook
  multiplication; container tamper/truncation/reorder rejection; hybrid
  transcript binding; Sigma group-action identities and validation rejects;
  sealed-keyfile roundtrip and per-field tamper/truncation rejection;
  PBKDF2 vector and boundary checks.
- **Toy analysis** (`analysis/toy`, promoted from local scratch):
  full orbit BFS against the class number, meet-in-the-middle key recovery,
  exponent-box distribution. See [toy.md](toy.md).

## 9. What is deliberately missing

Signatures, ratcheting, forward secrecy across containers, memory locking,
ACVP automation for the hybrid profile, a DNS/network protocol, and any
formal constant-time verification. Key storage is
limited to the passphrase-sealed file above; hardware keystores and OS-backed
key handles are not implemented. These are roadmap items, not accidents; the
README lists them so reviewers do not have to guess.
