#include "lat/serialize.h"

namespace geodesic::lat {

void poly_encode(int16_t a[256], uint8_t* out, unsigned d) noexcept {
  const uint32_t mask = (1u << d) - 1u;
  uint32_t acc = 0;
  unsigned bits = 0;
  std::size_t o = 0;
  for (int i = 0; i < 256; ++i) {
    acc |= (static_cast<uint32_t>(a[i]) & mask) << bits;
    bits += d;
    while (bits >= 8) {
      out[o] = static_cast<uint8_t>(acc);
      ++o;
      acc >>= 8;
      bits -= 8;
    }
  }
  /* 256*d is a multiple of 8, so nothing is left over. */
}

void poly_decode(int16_t a[256], const uint8_t* in, unsigned d) noexcept {
  const uint32_t mask = (1u << d) - 1u;
  uint32_t acc = 0;
  unsigned bits = 0;
  std::size_t o = 0;
  for (int i = 0; i < 256; ++i) {
    while (bits < d) {
      acc |= static_cast<uint32_t>(in[o]) << bits;
      ++o;
      bits += 8;
    }
    a[i] = static_cast<int16_t>(acc & mask);
    acc >>= d;
    bits -= d;
  }
}

} // namespace geodesic::lat
