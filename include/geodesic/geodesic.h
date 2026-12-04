/* GEODESIC-PQ public API.
 *
 * Two post-quantum layers under one construction discipline:
 *   Lambda  - Module-LWE lattice layer (Kyber / FIPS 203 profile)
 *   Sigma   - commutative CSIDH-style isogeny action layer (research)
 *
 * The library is C++20 internally and exposes a C-compatible surface so the
 * API contract survives any later binding layer.
 */
#ifndef GEODESIC_GEODESIC_H
#define GEODESIC_GEODESIC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GEODESIC_VERSION_MAJOR 0
#define GEODESIC_VERSION_MINOR 1
#define GEODESIC_VERSION_PATCH 0

/* "0.1.0" */
const char* geodesic_version(void);

/* Runs the built-in known-answer self-test over the primitives compiled into
 * this build. Returns 0 when every check passes, non-zero otherwise.
 * Safe to call from any thread; performs no allocation. */
int geodesic_selftest(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* GEODESIC_GEODESIC_H */
