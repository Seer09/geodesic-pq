/* BPP-derived decimal/hex digits of pi, used only as a provenance
 * artifact for the GEODESIC-PQ paper trail.
 *
 * This module is NOT part of any cryptographic construction: no key,
 * nonce, salt, seed or digest in the library is derived from these
 * digits, and no security claim depends on them. They exist so that
 * documentation and test vectors can cite a single reproducible constant
 * (see docs/hodge.md). The generator is a fixed-point evaluation of the
 * Bailey-Borwein-Plouffe series
 *
 *   pi = sum_k 16^-k * (4/(8k+1) - 2/(8k+4) - 1/(8k+5) - 1/(8k+6))
 *
 * with enough guard bits that the emitted digits are exact for the
 * supported range. */
#ifndef GEODESIC_CORE_PI_H
#define GEODESIC_CORE_PI_H

#include <cstddef>
#include <cstdint>

namespace geodesic::core {

/* Largest digit count the generator supports (it allocates a fixed
 * 4*4096-bit accumulator). */
inline constexpr std::size_t kPiMaxHexDigits = 4096;

/* Writes the first n hexadecimal digits of pi after the point, uppercase,
 * without a "3." prefix (e.g. the first digit is '2' of 3.243F...).
 * Returns false when n exceeds kPiMaxHexDigits or out is null. */
bool pi_hex_digits(uint8_t* out, std::size_t n) noexcept;

} // namespace geodesic::core

#endif // GEODESIC_CORE_PI_H
