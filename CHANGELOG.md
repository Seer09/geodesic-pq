# Changelog

## [0.1.0] - 2026-12-04

**Research prototype. Not independently audited. Not for production use.**

### Implemented

- ML-KEM-768 (FIPS 203) key generation, encapsulation, and decapsulation
- X25519 (RFC 7748) and the ML-KEM-768 + X25519 hybrid KEM
- HKDF-SHA3-256 combiner binding both ciphertexts and public keys
- Chunked ChaCha20-Poly1305 container with authenticated header, chunk
  index, and final-chunk bit
- Sealed secret-key files using PBKDF2-HMAC-SHA3-256 and
  ChaCha20-Poly1305
- CLI for key generation, encapsulation, sealing, opening, fingerprints,
  ACVP vectors, and WireGuard preshared-key derivation
- Experimental CSIDH-512 Sigma KEM and toy analysis harness, labelled LAB
  and not enabled by default
- Apache-2.0 license, NOTICE, and a security policy
- Portable Visual Studio 2022 CMake presets and build helper

### Test evidence

- `geodesic_tests`: 17 suites, 5,974 checks, 0 failures on MSVC x64
  Release (2026-12-04).
- NIST ACVP ML-KEM-768: 80 cases (25 keyGen, 25 encapsulation, 10
  decapsulation, 10 encapsulation-key check, 10 decapsulation-key check),
  run verbatim.
- CTest: 4/4 tests passed, including the 2,000-iteration mutation fuzz
  campaign.
- GitHub Actions CI builds and runs the suites on `windows-2022`.
- `geodesic_ct` is a dudect-style leak smoke test, not formal
  constant-time verification.

### Platform

- 64-bit Windows with Visual Studio 2022 (MSVC 19.x)
- CMake >= 3.28; Visual Studio 2022 generator
- Linux, macOS, ARM64, and 32-bit builds are not supported

### Known limitations

- No independent security audit, formal verification, or FIPS 140-3
  validation.
- The experimental Sigma layer is variable-time and its security level is
  unverified.
- No signatures, sender authentication, replay protection, or forward
  secrecy.
- PBKDF2 is not memory-hard; sealed-keyfile security depends on passphrase
  entropy.
- `open` streams authenticated chunks; callers needing all-or-nothing
  output must buffer or use a temporary file.
- No metadata protection and no defense against a compromised endpoint.

### Artifacts

Source-only release. No unsigned Windows binaries are published.
SHA-256 checksums for the source archive are in the GitHub release notes.
