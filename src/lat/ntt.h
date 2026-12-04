/* Number-theoretic transform over Z_q[X]/(X^256 + 1) for q = 3329.
 *
 * The NTT is the CRT decomposition of the ring at the 256 roots of
 * X^256 + 1; zeta = 17 is a primitive 256th root of unity modulo q. Twiddle
 * factors are generated at compile time in Montgomery form, so the table is
 * auditable as one formula rather than 128 copied constants.
 */
#ifndef GEODESIC_LAT_NTT_H
#define GEODESIC_LAT_NTT_H

#include <array>
#include <cstddef>
#include <cstdint>

#include "lat/reduce.h"

namespace geodesic::lat {
namespace detail {

constexpr uint32_t bitrev7(uint32_t x) noexcept {
  uint32_t r = 0;
  for (int i = 0; i < 7; ++i) {
    r = (r << 1) | (x & 1u);
    x >>= 1;
  }
  return r;
}

constexpr uint32_t powmod(uint32_t b, uint32_t e, uint32_t m) noexcept {
  uint64_t r = 1;
  uint64_t x = b % m;
  while (e != 0) {
    if ((e & 1u) != 0) {
      r = (r * x) % m;
    }
    x = (x * x) % m;
    e >>= 1;
  }
  return static_cast<uint32_t>(r);
}

constexpr int16_t to_centered(uint32_t v) noexcept {
  return static_cast<int16_t>(v > static_cast<uint32_t>(KYBER_Q / 2)
                                  ? static_cast<int32_t>(v) - KYBER_Q
                                  : static_cast<int32_t>(v));
}

/* ZETAS[i] = zeta^bitrev7(i) * R mod q, centred. */
constexpr std::array<int16_t, 128> make_zetas() noexcept {
  std::array<int16_t, 128> z{};
  for (std::size_t i = 0; i < z.size(); ++i) {
    const uint32_t e = bitrev7(static_cast<uint32_t>(i));
    const uint32_t root = powmod(17, e, KYBER_Q);
    const uint32_t mont =
        static_cast<uint32_t>((static_cast<uint64_t>(root) * KYBER_R) %
                              static_cast<uint64_t>(KYBER_Q));
    z[i] = to_centered(mont);
  }
  return z;
}

}  // namespace detail

inline constexpr std::array<int16_t, 128> ZETAS = detail::make_zetas();

namespace detail {

/* INV_ZETAS[i] = zeta^(-bitrev7(i)) * R mod q, i.e. the multiplicative inverse
 * of ZETAS[i]. Every butterfly of the inverse network uses the inverse of the
 * twiddle the forward network applied at the corresponding butterfly; walking
 * the forward levels in reverse order is what makes the two compose to R*I. */
constexpr std::array<int16_t, 128> make_inv_zetas() noexcept {
  std::array<int16_t, 128> z{};
  for (std::size_t i = 0; i < z.size(); ++i) {
    const uint32_t e = bitrev7(static_cast<uint32_t>(i));
    const uint32_t root = powmod(17, (256u - e) & 255u, KYBER_Q);
    const uint32_t mont = static_cast<uint32_t>(
        (static_cast<uint64_t>(root) * KYBER_R) % static_cast<uint64_t>(KYBER_Q));
    z[i] = to_centered(mont);
  }
  return z;
}

} // namespace detail

inline constexpr std::array<int16_t, 128> INV_ZETAS = detail::make_inv_zetas();

/* In-place forward transform. Input coefficients must fit in int16. */
void ntt(int16_t a[256]) noexcept;

/* In-place inverse transform, scaled by R so that it undoes ntt() up to the
 * factor R: invntt_tomont(ntt(a)) == a * R.
 *
 * Precondition: every coefficient is in (-q, q). The forward transform output
 * is only bounded by 8q, so reduce with poly_reduce() before calling this. */
void invntt_tomont(int16_t a[256]) noexcept;

/* One 2-coefficient base multiplication. r must not alias a or b. */
void basemul_pair(int16_t r[2], const int16_t a[2], const int16_t b[2],
                  int16_t zeta) noexcept;

/* Pointwise product of two transformed polynomials: evaluates to
 * a * b * R^-1 in the NTT domain. r must not alias a or b. */
void poly_basemul(int16_t r[256], const int16_t a[256],
                  const int16_t b[256]) noexcept;

}  // namespace geodesic::lat

#endif  // GEODESIC_LAT_NTT_H
