#include <cstring>

#include "harness.h"
#include "lat/ntt.h"
#include "lat/poly.h"
#include "lat/reduce.h"

using namespace geodesic::lat;

namespace {

uint64_t g_state = 0x243f6a8885a308d3ULL;

uint32_t next_u32() {
  g_state = g_state * 6364136223846793005ULL + 1442695040888963407ULL;
  return static_cast<uint32_t>(g_state >> 33);
}

void random_poly(int16_t a[256]) {
  for (int i = 0; i < 256; ++i) {
    a[i] = static_cast<int16_t>(next_u32() % 3329u);
  }
}

}  // namespace

int test_ntt() {
  gt::begin_suite();

  /* The twiddle table is generated from zeta = 17; these two entries are the
   * published Kyber reference values and pin the generator. */
  CHECK(ZETAS[0] == -1044);
  CHECK(ZETAS[1] == -758);
  CHECK(ZETAS[127] == 1628);

  /* montgomery_reduce must implement a * R^-1 mod q. R^-1 = 169 mod q. */
  for (int iter = 0; iter < 2000; ++iter) {
    const int32_t a =
        static_cast<int32_t>(next_u32() % (1u << 21)) - (1 << 20);
    const int16_t got = montgomery_reduce(a);

    int64_t want = static_cast<int64_t>(a) * 169 % 3329;
    if (want < 0) {
      want += 3329;
    }
    int32_t have = got;
    have += 3329;
    have %= 3329;
    CHECK(static_cast<int64_t>(have) == want);
  }

  /* invntt_tomont(ntt(a)) == a * R. */
  {
    int16_t a[256];
    int16_t c[256];
    random_poly(a);
    std::memcpy(c, a, sizeof c);
    ntt(c);
    CHECK(std::memcmp(c, a, sizeof c) != 0);
    poly_reduce(c);
    invntt_tomont(c);
    for (int i = 0; i < 256; ++i) {
      const int32_t want =
          static_cast<int32_t>(a[i]) * static_cast<int32_t>(KYBER_R) % 3329;
      CHECK(poly_canonical(c[i]) == static_cast<int16_t>(want));
    }
  }

  /* NTT-based multiplication must equal negacyclic schoolbook multiplication. */
  for (int trial = 0; trial < 8; ++trial) {
    int16_t a[256];
    int16_t b[256];
    int16_t want[256];
    int16_t na[256];
    int16_t nb[256];
    int16_t got[256];

    random_poly(a);
    random_poly(b);
    poly_mul_schoolbook(want, a, b);

    std::memcpy(na, a, sizeof na);
    std::memcpy(nb, b, sizeof nb);
    ntt(na);
    ntt(nb);
    poly_reduce(na);
    poly_reduce(nb);
    poly_basemul(got, na, nb);
    poly_reduce(got);
    invntt_tomont(got);

    for (int i = 0; i < 256; ++i) {
      CHECK(poly_canonical(got[i]) == want[i]);
    }
  }

  /* poly_tomont multiplies by R: reducing the result back recovers x. */
{
  int16_t a[256];
  int16_t b[256];
  random_poly(a);
  poly_canonicalize(a);
  std::memcpy(b, a, sizeof b);
  poly_tomont(b);
  for (int i = 0; i < 256; ++i) {
    CHECK(poly_canonical(montgomery_reduce(b[i])) == a[i]);
  }
}

/* Multiplication by the unit polynomial is the identity. */
  {
    int16_t one[256] = {};
    int16_t a[256];
    int16_t want[256];
    int16_t na[256];
    int16_t n1[256];
    int16_t got[256];

    one[0] = 1;
    random_poly(a);
    poly_mul_schoolbook(want, a, one);

    std::memcpy(na, a, sizeof na);
    std::memcpy(n1, one, sizeof n1);
    ntt(na);
    ntt(n1);
    poly_reduce(na);
    poly_reduce(n1);
    poly_basemul(got, na, n1);
    poly_reduce(got);
    invntt_tomont(got);

    for (int i = 0; i < 256; ++i) {
      CHECK(poly_canonical(got[i]) == want[i]);
    }
  }

  return gt::summary("ntt");
}
