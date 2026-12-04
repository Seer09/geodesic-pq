/* X25519 (RFC 7748) on Curve25519. Field elements use five 51-bit limbs
 * and the Montgomery ladder is branch-free with masked swaps, so scalar
 * multiplication is constant time for any scalar and u-coordinate. */
#ifndef GEODESIC_ECC_CURVE25519_H
#define GEODESIC_ECC_CURVE25519_H

#include <cstddef>
#include <cstdint>

namespace geodesic::ecc {

inline constexpr std::size_t X25519_BYTES = 32;

/* out <- X25519(scalar, u). The scalar is clamped (RFC 7748 section 5), the
 * top bit of u is ignored, and every 32-byte u is accepted; the all-zero
 * output for small-order inputs is the caller's to reject. */
void x25519(uint8_t out[X25519_BYTES], const uint8_t scalar[X25519_BYTES],
            const uint8_t u[X25519_BYTES]) noexcept;

/* out <- X25519(scalar, 9). */
void x25519_base(uint8_t out[X25519_BYTES],
                 const uint8_t scalar[X25519_BYTES]) noexcept;

} // namespace geodesic::ecc

#endif // GEODESIC_ECC_CURVE25519_H
