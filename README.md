# GEODESIC-PQ

A from-scratch post-quantum encryption suite in C++20 for 64-bit Windows/MSVC.

**Status: research prototype v0.1.0. Not independently audited. Not for
production use.**

## What this is

GEODESIC-PQ is an end-to-end testbed for hybrid post-quantum encryption:

- **Lambda / ML-KEM-768 (FIPS 203)** - the post-quantum KEM, implemented
  from the standard and checked byte-for-byte against official NIST ACVP
  vectors.
- **X25519 (RFC 7748)** - the classical KEM component, combined with
  ML-KEM-768 through an extract-then-expand combiner.
- **GEODESIC-L3 hybrid** - the default profile: hybrid KEM, HKDF-SHA3-256,
  and a chunked ChaCha20-Poly1305 container.
- **Sealed keyfiles** - optional passphrase protection for secret keys.
- **Sigma (experimental CSIDH-512)** - a LAB-only isogeny KEM for studying
  the alternative construction. It is variable-time, its security level is
  unverified, and it is never enabled by default (docs/sigma.md).

The intended uses are reading, review, reproducible experiments, and
integration prototypes. It is not a supported product.

## What this is not

- **Not production encryption.** It has no independent audit, no external
  cryptographic review, and no compatibility or support guarantee.
- **Not FIPS 140-3 validated.** FIPS 203 is the ML-KEM algorithm standard;
  this implementation is not a certified module.
- **Not a signature or identity system.** A KEM establishes a shared key,
  not who created a container. Fingerprints are not signatures.
- **Not a messaging protocol.** There is no ratchet, forward secrecy,
  replay protection, key transparency, or multi-user access control.
- **Not portable.** The supported platform is 64-bit Windows with MSVC;
  there is no Linux or macOS CSPRNG backend.
- **Not a replacement for an audited tool** such as age, GPG, or a
  platform keystore when confidentiality matters.

## Audit status

There has been **no independent security audit** and no formal
verification. The test suites, ACVP vectors, and dudect-style timing
campaign are evidence that specific behaviours were checked; they are not
a security proof. Treat all output as research material.

## Platform support

Supported: **64-bit Windows** with **Visual Studio 2022** (MSVC 19.x)
and CMake >= 3.28. Ninja is optional. CI pins `windows-2022`.
`src/core/random.cpp`
deliberately fails to compile on non-Windows platforms because no other
CSPRNG backend is implemented. Linux, macOS, ARM64, and 32-bit builds are
not supported.

## Threat model

**Goal.** Protect the confidentiality and integrity of file payloads with
a recipient's hybrid public key, including against an adversary who records
ciphertexts now and can later run a quantum computer.

**Assumes.**

- The endpoint, operating system, and build are trusted and free of malware.
- The recipient's secret key and passphrase remain secret.
- Public keys and fingerprints are obtained and verified through a channel
  the user already trusts. A fingerprint is a comparison value, not proof
  of authorship.
- The Windows system RNG (`BCryptGenRandom`) is sound.
- The passphrase, when used, has enough entropy to resist offline guessing.

**Protects against.** An attacker who can read, alter, reorder, or truncate
containers, provided the hybrid KEM, HKDF/HMAC, SHA3, and
ChaCha20-Poly1305 assumptions hold. The header, chunk index, final-chunk
bit, and ciphertext are authenticated. A wrong key or modified container
fails authentication instead of releasing unauthenticated plaintext.

**Does not protect against.** A compromised endpoint, keylogger, memory
scraping, physical access, ransomware, or an attacker who obtains the
secret key or passphrase. It does not hide file sizes, filenames, access
patterns, or other metadata. It does not prevent replay of a complete,
previously valid container. It provides no sender authentication and no
forward secrecy if the long-term secret key is later compromised. It makes
no formal side-channel guarantee; the Sigma LAB layer is explicitly
variable-time.

## Known limitations

- **Windows/MSVC only.** The build and RNG backend are not portable.
- **Sigma is not production cryptography.** CSIDH-512 is variable-time,
  its security level is unverified, and kill criterion KC-3 keeps it off
  the default path.
- **No signatures or sender identity.** Anyone with the public key can
  create a container; authenticity requires an external signature or a
  trusted channel.
- **No forward secrecy.** Compromise of the long-term secret key exposes
  containers encrypted to it.
- **PBKDF2 is not memory-hard.** Sealed keyfiles use 100,000
  PBKDF2-HMAC-SHA3-256 iterations; a weak passphrase remains guessable
  offline.
- **Raw keys without `--passphrase`.** The CLI writes unsealed secret keys
  when passphrase protection is not requested; protect the filesystem and
  backups accordingly.
- **Streaming `open`.** Plaintext chunks are released as they authenticate.
  Callers that need all-or-nothing output must buffer or write to a
  temporary file and rename only on success.
- **Limited side-channel evidence.** The dudect-style campaign is a smoke
  test for gross leaks, not formal constant-time verification.
- **No audit, no FIPS validation, no standard status.** The container
  format is a project specification, not an interoperable standard.

## What works today

| Component | Status | Evidence (suite / checks) |
|---|---|---|
| ML-KEM-768 keygen/encaps/decaps (FIPS 203) | working | ACVP 80 cases (23 harness assertions) + `kem` 49 + `kem-kat` 65 |
| X25519 (RFC 7748) | working | `curve25519` 11 |
| HKDF-SHA3-256, HMAC-SHA3-256 | working | `hkdf` 22 |
| SHA3/SHAKE (FIPS 202) | working | `keccak` 9 |
| ChaCha20-Poly1305 (RFC 8439) | working | `aead` 33 |
| Container v1 (hybrid KEM + chunked DEM) | working | `container` 131, including tampering |
| Hybrid KEM combiner | working | `hybrid` 46 |
| Sealed secret-key file (PBKDF2-HMAC-SHA3-256 + ChaCha20-Poly1305) | working | `keyfile` 51, including tampering |
| PBKDF2-HMAC-SHA3-256 | working | `kdf` 26, Python-derived vectors |
| Key fingerprint (`fingerprint`) | working | manual Python cross-check; no dedicated automated suite |
| WireGuard preshared-key derivation (`preshared-*`) | working | manual roundtrip and base64 cross-check; no dedicated automated suite |
| Sigma KEM (CSIDH-512 LAB) | experimental | `sigma-kem` 56; 671 total across the four `sigma-*` suites |
| pi BPP provenance generator (`core/pi`) | working | `pi` 17; pinned 4 MiB table + 200-digit vector |
| Sigma toy analysis (G2) | analysis only | orbit 2865 = class number; MitM 3/3 at depth 3; box distance 0.105 at box/h ~ 5; not an automated test |

The counts above are a dated snapshot. At the v0.1.0 tree (2026-12-04,
MSVC x64 Release), `geodesic_tests.exe` reports **17 suites, 5,974 checks,
0 failures**, then prints `ALL TESTS PASSED`. Re-run the binary and compare;
the count may change as tests are added. The pi generator is a provenance
artifact only; no key material is derived from it (see docs/hodge.md).

## Conformance artifacts

- `geodesic acvp <prompt.json> <expected.json>` runs the official NIST ACVP
  ML-KEM-768 JSON pairs verbatim (source URLs and SHA-256 pins in
  `tests/vectors/acvp/SOURCE.md`): 25 keyGen, 25 encapsulation, 10
  decapsulation, 10 encapsulation-key check and 10 decapsulation-key check
  cases, all green.
- `tests/vectors/pi_table_4MiB.txt` is the first 4 194 304 hexadecimal digits
  of pi (4 MiB of ASCII), generated by `tools/pi_table.py` with GMP/MPFR at
  two guard widths, verified in full against an independent mpmath
  binary-splitting computation, and pinned by SHA-256
  `b8e8d1fa9ab3ea5281298018aeddf43fdc441df45f8e7a99067712687e887dbb` and
  SHA3-256
  `017e762cdbc2dfc4bf58aa30be8ccd3da4e4ed656d8b7aa0d10776b7b97b4e58`.
  It is provenance only: no key, seed, nonce or digest comes from it.
- `geodesic_ct` is a dudect-style Welch t campaign over ML-KEM decapsulation,
  encapsulation, X25519, `ct_memcmp` and hybrid decapsulation; recorded runs
  report |t| below 10 for every case. This is a leak smoke test, not formal
  constant-time verification.

## Build (Windows / MSVC)

Requirements: 64-bit Windows, Visual Studio 2022 with the **Desktop
development with C++** workload, and CMake >= 3.28. The presets use the
Visual Studio 2022 generator; Ninja is not required. This matches CI
(`.github/workflows/ci.yml`), which runs on `windows-2022`.

Quick start:

```powershell
# configure + build + test (Release)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Config Release

# Debug, or build without running tests
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Config Debug
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Config Release -NoTest
```

The helper locates Visual Studio through `vswhere.exe` and uses CMake from
`PATH` or from the Visual Studio installation. There are no machine-specific
paths in `CMakePresets.json`.

To drive CMake manually, use a **Developer PowerShell for VS 2022**, or
load the helper environment first if `cmake` is not on `PATH`:

```powershell
. .\scripts\devshell.ps1
cmake --preset vs2022-x64
cmake --build --preset vs2022-release
ctest --preset vs2022-release
```

For a Debug build, use `--preset vs2022-debug` for both build and test.
`scripts/devshell.ps1` imports the MSVC, CMake, and (if present) Ninja
environment into the current PowerShell.

Artifacts are written under `build\vs2022-x64\Release\` (or `Debug\`).
Run the tests and the known-answer self-test:

```powershell
.\build\vs2022-x64\Release\geodesic_tests.exe
.\build\vs2022-x64\Release\geodesic.exe selftest
```

## Command line

```text
geodesic <command> [args]

  version print the library version
  selftest run the known-answer self-test
  keygen <prefix> [--passphrase]  write <prefix>.pk and <prefix>.sk
  encaps <pk> <ct> <ss> hybrid encapsulation
  decaps <sk> <ct> <ss> hybrid decapsulation
  seal <pk> <plain> <container> encrypt a file
  open <sk> <container> <plain> decrypt a file
  fingerprint <file> SHA3-256 of a key or any file
  acvp <prompt> <expected> NIST ACVP ML-KEM-768 JSON test vectors
  preshared-encaps <pk> <ct> <psk>  hybrid KEM -> WireGuard PSK
  preshared-decaps <sk> <ct> <psk>  recover the same PSK
  sigma-keygen <prefix> write <prefix>.pk and <prefix>.sk
  sigma-encaps <pk> <ct> <ss> LAB: experimental CSIDH-512 KEM
  sigma-decaps <sk> <ct> <ss> sigma encapsulation/decapsulation

pi <count> [out] provenance: first <count> hex digits of pi
```

Without `--passphrase`, CLI keys are raw bytes in small files. With it,
`<prefix>.sk` is sealed: PBKDF2-HMAC-SHA3-256 (100 000 iterations, ~0.33 s)
stretches the passphrase and ChaCha20-Poly1305 encrypts the key under the 60-
byte header as AAD. The passphrase is prompted on the console without echo, or
read as the first line of stdin when piped (two lines for `keygen`, which asks
for confirmation). PBKDF2 is a work factor, not memory-hard: use a long random
passphrase. The `pi` verb exists for the provenance trail described in
docs/hodge.md and is not used by any cryptographic code path.

## Protecting files and keys

```powershell
# keypair with the secret key sealed under a passphrase
.\build\vs2022-x64\Release\geodesic.exe keygen C:\keys\vault --passphrase

# verify the public key out of band
.\build\vs2022-x64\Release\geodesic.exe fingerprint C:\keys\vault.pk

# seal and open (prompts for the passphrase)
.\build\vs2022-x64\Release\geodesic.exe seal C:\keys\vault.pk report.pdf report.gpq
.\build\vs2022-x64\Release\geodesic.exe open C:\keys\vault.sk report.gpq report.pdf

# derive a WireGuard PresharedKey, then install it as [Peer] PresharedKey
.\build\vs2022-x64\Release\geodesic.exe preshared-encaps C:\keys\vault.pk wg.ct wg.psk
.\build\vs2022-x64\Release\geodesic.exe preshared-decaps C:\keys\vault.sk wg.ct wg.psk
```

A KEM is not a signature: `seal` cannot tell you who wrote a container, so
confirm the fingerprint of `vault.pk` over a channel you already trust. For
long-lived archives, a quantum adversary can record now and decrypt later, which
is exactly the case the hybrid layer is designed for. Back up the sealed
`.sk`: losing it loses the data.

## Measured performance

Release build, one thread, MSVC, 64-bit Windows (numbers will move by a few
percent between machines):

| Operation | time |
|---|---|
| ML-KEM-768 keypair / encaps / decaps | 0.09 / 0.09 / 0.10 ms |
| X25519 base / variable | 0.24 / 0.22 ms |
| Hybrid keypair / encaps / decaps | 0.27 / 0.51 / 0.32 ms |
| ChaCha20-Poly1305 seal / open 64 KiB | 0.28 / 0.27 ms |
| Container seal / open 1 MiB | 5.3-8.2 / 5.3 ms |
| Sealed keyfile seal / open (2464-byte SK) | 0.33 / 0.35 s |
| Sigma action (CSIDH-512) | 0.11-0.13 s across runs |
| Sigma validate | 5.5 ms |
| Sigma KEM keypair / encaps / decaps | 109 / 228 / 125 ms |

The Sigma numbers matter: they are variable-time, yet already far above the
50 ms/op threshold that was set as kill criterion **KC-3** (the range reflects
run-to-run variation on one machine; every run is comfortably over the bar). The Sigma layer is
therefore frozen as a LAB research artifact and is not on the default path
(see docs/parameters.md).

## Security posture

- **Default profile**: ML-KEM-768 + X25519 hybrid, HKDF-SHA3-256 combiner
  binding both ciphertexts and both public keys, ChaCha20-Poly1305 DEM with
  per-chunk AAD binding to the header and chunk index.
- **No exotic-math key material**: the default path is standardized
  primitives only. The isogeny layer is isolated behind its own profile and
  its own CLI verbs.
- **Constant-time posture**: the ML-KEM and X25519 code paths avoid
  secret-dependent branches and table lookups; the CSIDH-512 action is
  explicitly variable-time and documented as such. A dudect-style Welch t
  campaign (`analysis/ct`, `geodesic_ct`) is recorded in docs/parameters.md;
  it is a smoke test for gross leaks, not formal verification.
- **At-rest key protection**: the optional sealed keyfile uses
  PBKDF2-HMAC-SHA3-256 at 100 000 iterations plus ChaCha20-Poly1305 with the
  header as AAD. PBKDF2 is a work factor, not memory-hard; passphrase entropy
  dominates. Fingerprints are SHA3-256 over the raw key bytes and are not
  signatures.
- **Not claimed**: side-channel resistance on every platform, FIPS 140-3
  validation, formal verification, signature support, hardware key storage,
  protocol composition beyond the container format.

## Kill criteria

Recorded before implementation and still binding:

| ID | Criterion | Status |
|---|---|---|
| KC-1 | Sigma < 2^128 security at the G3 gate | open |
| KC-2 | ML-KEM fails ACVP or the FO transform breaks | passed (ACVP green) |
| KC-3 | constant-time Sigma > 50 ms/op | **triggered** (see above) |
| KC-4 | two gates slip by more than four weeks | open |

Consequence of KC-3: Sigma stays research-only; the shipped construction is
the hybrid ML-KEM-768 + X25519 layer. This is documented, not hidden.

## Layout

```text
include/geodesic/ public C API
src/lat/ Module-LWE lattice arithmetic (NTT, sampling, K-PKE)
src/kem/ ML-KEM-768 and the hybrid KEM
src/ecc/ X25519
src/core/ SHA3/SHAKE, HKDF/HMAC, PBKDF2, platform RNG, pi BPP (provenance), constant-time helpers
src/acvp/ minimal JSON parser and NIST ACVP ML-KEM-768 harness
src/dem/ ChaCha20, Poly1305, AEAD, container format, sealed keyfile
src/sigma/ experimental CSIDH-512 action and KEM (LAB)
src/api/ public API implementation
src/cli/ command-line tool
tests/ unit tests and known-answer tests, tests/vectors/ pinned vectors (ACVP JSON, 4 MiB pi table)
tools/ reproducible pi table generator (gmpy2) and vector regeneration notes
analysis/ct/ dudect-style constant-time timing campaign
scripts/ build and dev-shell helpers
docs/ design, parameters, Sigma notes, toy analysis
```

Further reading: [docs/design.md](docs/design.md),
[docs/parameters.md](docs/parameters.md), [docs/sigma.md](docs/sigma.md),
[docs/toy.md](docs/toy.md), [docs/hodge.md](docs/hodge.md).

## License

GEODESIC-PQ is licensed under the Apache License, Version 2.0. See
[LICENSE](LICENSE) and [NOTICE](NOTICE).

The Sigma layer follows the public-domain CSIDH reference implementation by
Wouter Castryck, Tanja Lange, Chloe Martindale, Lorenz Panny and Joost Renes
(https://csidh.isogeny.org/), adapted and in places rewritten; see
docs/sigma.md and analysis/toy/REFERENCE_LICENSE.txt for the exact provenance.