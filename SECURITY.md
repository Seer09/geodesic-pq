# Security Policy

GEODESIC-PQ is a research prototype. It has not been independently
audited and must not be used to protect production data.

## Supported versions

Security fixes are made on `main` and, when a release exists, on the
latest tagged release. Older commits and tags are not supported.

## In scope

- ML-KEM-768 key generation, encapsulation, and decapsulation
- X25519 and the ML-KEM/X25519 hybrid combiner
- SHA3/SHAKE, HKDF, HMAC, PBKDF2, and the container key schedule
- ChaCha20-Poly1305 and the chunked container format
- Sealed secret-key files and passphrase handling
- CLI handling of keys, passphrases, plaintext, and temporary files
- The experimental CSIDH-512 Sigma layer, including its documented
  variable-time behaviour

## Out of scope

- Attacks that require an already-compromised host, malware, or physical
  access to the machine
- Loss of a passphrase or secret key
- Vulnerabilities in Windows, Visual Studio, or other third-party
  software that are not caused by this repository
- Denial of service caused solely by deliberately enormous inputs on a
  machine that is already resource-constrained

Side-channel findings are in scope. The project makes no formal
constant-time guarantee, and the Sigma layer is explicitly variable-time.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's
**Security** tab and select **Report a vulnerability**. Do not open a
public issue containing an exploit, a working attack, real key material,
or a passphrase.

If private reporting is unavailable, open a public issue that says only
that you need a private security contact. Do not include technical
details or secrets in that issue.

A useful report includes the affected commit or version, the platform,
the impact, and a minimal reproduction using test keys only.

## What to expect

- We aim to acknowledge a report within 7 calendar days.
- Triage and remediation are best effort; no fix deadline is promised.
- We will keep the reporter informed and credit them if they wish.
- There is no bug bounty.

Please allow time for a fix before public disclosure. We aim to
coordinate disclosure within 90 days, but the timing depends on the
severity and the availability of a correct fix.

## Safe testing

Test only against systems and data you own or have explicit permission
to test. Use generated test keys rather than real user keys, and do not
include secrets in reports, logs, screenshots, or proof-of-concept code.
