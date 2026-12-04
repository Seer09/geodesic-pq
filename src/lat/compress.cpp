#include "lat/compress.h"

#include "lat/reduce.h"

namespace geodesic::lat {

int16_t compress_d(int16_t x, unsigned d) noexcept {
  /* round(2^d * x / q) mod 2^d, with the division done on non-negative
   * integers: x is canonical, so 2^d*x + q/2 is exact in 32 bits. */
  const int32_t num =
      (static_cast<int32_t>(x) << d) + static_cast<int32_t>(KYBER_Q / 2);
  const int32_t v = num / static_cast<int32_t>(KYBER_Q);
  return static_cast<int16_t>(v & ((1 << d) - 1));
}

int16_t decompress_d(int16_t y, unsigned d) noexcept {
  const int32_t num = static_cast<int32_t>(y) * static_cast<int32_t>(KYBER_Q) +
                      (1 << (d - 1));
  return static_cast<int16_t>(num >> d);
}

void poly_compress(int16_t r[256], const int16_t a[256], unsigned d) noexcept {
  for (int i = 0; i < 256; ++i) {
    r[i] = compress_d(a[i], d);
  }
}

void poly_decompress(int16_t r[256], const int16_t a[256],
                     unsigned d) noexcept {
  for (int i = 0; i < 256; ++i) {
    r[i] = decompress_d(a[i], d);
  }
}

} // namespace geodesic::lat
