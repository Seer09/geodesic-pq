/* Modular reduction for the Kyber lattice (q = 3329, n = 256). */
#ifndef GEODESIC_LAT_REDUCE_H
#define GEODESIC_LAT_REDUCE_H

#include <cstdint>

namespace geodesic::lat {

constexpr int16_t KYBER_Q = 3329;
constexpr uint16_t KYBER_R = 2285;     /* 2^16 mod q */
constexpr int16_t KYBER_QINV = -3327;  /* q^-1 mod 2^16, signed */

/* Computes a * R^-1 mod q for |a| < 2^26, returning a value in (-q, q).
 * The right shift of a negative value is arithmetic on MSVC, which is what
 * the floor division requires; a test pins this behaviour. */
inline int16_t montgomery_reduce(int32_t a) noexcept {
  const int16_t t = static_cast<int16_t>(
      static_cast<int32_t>(static_cast<int16_t>(a)) * KYBER_QINV);
  const int32_t u = (a - static_cast<int32_t>(t) * KYBER_Q) >> 16;
  return static_cast<int16_t>(u);
}

/* Barrett reduction to (-q/2, q/2]. */
inline int16_t barrett_reduce(int16_t a) noexcept {
  constexpr int32_t V = ((1 << 26) + KYBER_Q / 2) / KYBER_Q;
  const int32_t t = (V * static_cast<int32_t>(a) + (1 << 25)) >> 26;
  return static_cast<int16_t>(static_cast<int32_t>(a) - t * KYBER_Q);
}

}  // namespace geodesic::lat

#endif  // GEODESIC_LAT_REDUCE_H
