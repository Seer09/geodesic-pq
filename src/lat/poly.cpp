#include "lat/poly.h"

#include "lat/reduce.h"

namespace geodesic::lat {

int16_t poly_canonical(int16_t v) noexcept {
  const int16_t r = barrett_reduce(v);
  const uint16_t u = static_cast<uint16_t>(r);
  const uint16_t neg = static_cast<uint16_t>(u >> 15); /* 1 when r < 0 */
  return static_cast<int16_t>(u + neg * static_cast<uint16_t>(KYBER_Q));
}

void poly_canonicalize(int16_t a[256]) noexcept {
  for (int i = 0; i < 256; ++i) {
    a[i] = poly_canonical(a[i]);
  }
}

void poly_reduce(int16_t a[256]) noexcept {
  for (int i = 0; i < 256; ++i) {
    a[i] = barrett_reduce(a[i]);
  }
}

void poly_tomont(int16_t a[256]) noexcept {
  /* R^2 mod q = 2285^2 mod 3329 = 1353. */
  constexpr int16_t MONT_R2 = 1353;
  for (int i = 0; i < 256; ++i) {
    a[i] = montgomery_reduce(static_cast<int32_t>(a[i]) * MONT_R2);
  }
}

void poly_mul_schoolbook(int16_t r[256], const int16_t a[256],
                         const int16_t b[256]) noexcept {
  int64_t acc[256] = {};
  for (int i = 0; i < 256; ++i) {
    const int64_t ai = poly_canonical(a[i]);
    for (int j = 0; j < 256; ++j) {
      const int64_t prod = ai * static_cast<int64_t>(poly_canonical(b[j]));
      const int idx = i + j;
      if (idx < 256) {
        acc[idx] += prod;
      } else {
        acc[idx - 256] -= prod; /* X^256 == -1 */
      }
    }
  }
  for (int i = 0; i < 256; ++i) {
    int64_t v = acc[i] % static_cast<int64_t>(KYBER_Q);
    if (v < 0) {
      v += KYBER_Q;
    }
    r[i] = static_cast<int16_t>(v);
  }
}

void poly_add(int16_t r[256], const int16_t a[256],
              const int16_t b[256]) noexcept {
  for (int i = 0; i < 256; ++i) {
    r[i] = static_cast<int16_t>(a[i] + b[i]);
  }
}

void poly_sub(int16_t r[256], const int16_t a[256],
              const int16_t b[256]) noexcept {
  for (int i = 0; i < 256; ++i) {
    r[i] = static_cast<int16_t>(a[i] - b[i]);
  }
}

}  // namespace geodesic::lat
