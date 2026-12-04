/* Sigma layer: CSIDH-512 class-group action on supersingular Montgomery
 * curves, and the canonical public-key validator.
 *
 * The action is the reference two-pass construction: one pass applies the
 * positive exponents to the curve, the other the negative exponents to the
 * quadratic twist. Sampling decides which pass a random point belongs to.
 * The exponent sign split is data-dependent (documented; a constant-time
 * variant is future work, see docs). */
#ifndef GEODESIC_SIGMA_ACTION_H
#define GEODESIC_SIGMA_ACTION_H

#include <cstddef>
#include <cstdint>

#include "sigma/fp.h"

namespace geodesic::sigma {

inline constexpr std::size_t kNumPrimes = 74;
inline constexpr int kMaxExponent = 5;

extern const uint64_t kPrimes[kNumPrimes];

/* Signed exponent per prime, |digits[i]| <= kMaxExponent. */
struct Exponent {
  int8_t digits[kNumPrimes];
};

void exponent_zero(Exponent* e) noexcept;

/* Decodes the reference implementation's packed private key. That code
 * packs even-index digits into the low nibble but reads them back from the
 * high nibble (and vice versa for odd indices); the sample keys were made
 * by that code, so interop follows the reader: even index = high nibble,
 * odd index = low nibble, each sign-extended from 4 bits. */
void exponent_from_packed(Exponent* e, const uint8_t packed[kNumPrimes / 2]) noexcept;

/* Writes the canonical packed form; digit i goes to the high nibble for
* even i and the low nibble for odd i, so exponent_from_packed inverts it. */
void exponent_to_packed(uint8_t packed[kNumPrimes / 2], const Exponent* e) noexcept;

/* out = [e] * in under the class-group action. Both are affine curve
 * coefficients in Montgomery form; out may alias in. */
void action(Fp* out, const Fp* in, const Exponent* e) noexcept;

/* Canonical supersingularity test for a public coefficient. Returns false
 * for A >= p, for the singular A = +-2, and for every non-supersingular
 * curve. Costs a few hundred scalar multiplications. */
bool validate_bytes(const uint8_t a[kFpBytes]) noexcept;

} // namespace geodesic::sigma

#endif // GEODESIC_SIGMA_ACTION_H