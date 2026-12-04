#include "lat/ntt.h"

namespace geodesic::lat {

void ntt(int16_t a[256]) noexcept {
  unsigned k = 1;
  for (int len = 128; len >= 2; len >>= 1) {
    for (int start = 0; start < 256; start += 2 * len) {
      const int16_t zeta = ZETAS[k];
      ++k;
      for (int j = start; j < start + len; ++j) {
        const int16_t t =
            montgomery_reduce(static_cast<int32_t>(zeta) * a[j + len]);
        a[j + len] = static_cast<int16_t>(a[j] - t);
        a[j] = static_cast<int16_t>(a[j] + t);
      }
    }
  }
}

void invntt_tomont(int16_t a[256]) noexcept {
  /* f = R^2 / 128 mod q */
  constexpr int16_t F = 1441;
  /* Retrace the forward levels from the last to the first: a pass with this
   * len undoes forward level 8 - p, whose twiddles are INV_ZETAS[base + g].
   * Note the table is NOT walked linearly -- reverse level order is what
   * pairs each butterfly with its own inverse twiddle. */
  unsigned base = 64;
  for (int len = 2; len <= 128; len <<= 1, base >>= 1) {
    unsigned g = 0;
    for (int start = 0; start < 256; start += 2 * len, ++g) {
      const int16_t zeta = INV_ZETAS[base + g];
      for (int j = start; j < start + len; ++j) {
        const int16_t t = a[j];
        /* The sum must be re-reduced at every level; without it the
         * coefficients grow by one factor of q per level and overflow. */
        a[j] = barrett_reduce(static_cast<int16_t>(t + a[j + len]));
        a[j + len] = montgomery_reduce(
            static_cast<int32_t>(zeta) * static_cast<int16_t>(t - a[j + len]));
      }
    }
  }
  for (int j = 0; j < 256; ++j) {
    a[j] = montgomery_reduce(static_cast<int32_t>(F) * a[j]);
  }
}

void basemul_pair(int16_t r[2], const int16_t a[2], const int16_t b[2],
                  int16_t zeta) noexcept {
  r[0] = montgomery_reduce(static_cast<int32_t>(a[1]) * b[1]);
  r[0] = montgomery_reduce(static_cast<int32_t>(r[0]) * zeta);
  r[0] = static_cast<int16_t>(
      r[0] + montgomery_reduce(static_cast<int32_t>(a[0]) * b[0]));
  r[1] = montgomery_reduce(static_cast<int32_t>(a[0]) * b[1]);
  r[1] = static_cast<int16_t>(
      r[1] + montgomery_reduce(static_cast<int32_t>(a[1]) * b[0]));
}

void poly_basemul(int16_t r[256], const int16_t a[256],
                  const int16_t b[256]) noexcept {
  for (int i = 0; i < 64; ++i) {
    basemul_pair(&r[4 * i], &a[4 * i], &b[4 * i], ZETAS[64 + i]);
    basemul_pair(&r[4 * i + 2], &a[4 * i + 2], &b[4 * i + 2],
                 static_cast<int16_t>(-ZETAS[64 + i]));
  }
}

}  // namespace geodesic::lat
