/* ByteEncode_d / ByteDecode_d (FIPS 203 Alg. 5 and 6).
 *
 * Coefficients are packed little-endian, least significant bit first:
 * bit (8*j + k) of the byte stream is bit k of the j-th output byte and
 * coefficient i occupies bits [i*d, i*d + d).
 *
 * Encoding is only defined for canonical coefficients: pass values in
 * [0, 2^d). Decoding of a 12-bit stream can produce values >= q, which the
 * caller must reject (this is the ML-KEM encapsulation key modulus check). */
#ifndef GEODESIC_LAT_SERIALIZE_H
#define GEODESIC_LAT_SERIALIZE_H

#include <cstddef>
#include <cstdint>

namespace geodesic::lat {

constexpr std::size_t poly_bytes(unsigned d) noexcept {
  return static_cast<std::size_t>(256) * d / 8;
}

void poly_encode(int16_t a[256], uint8_t* out, unsigned d) noexcept;
void poly_decode(int16_t a[256], const uint8_t* in, unsigned d) noexcept;

} // namespace geodesic::lat

#endif // GEODESIC_LAT_SERIALIZE_H
