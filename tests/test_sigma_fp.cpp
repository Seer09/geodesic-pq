/* F_p arithmetic for the CSIDH-512 prime, checked against independent
 * Python big-integer vectors in tests/vectors/sigma_fp.txt. */
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "harness.h"
#include "sigma/fp.h"

using namespace geodesic::sigma;

#ifndef GEODESIC_VECTORS_DIR
#define GEODESIC_VECTORS_DIR "tests/vectors"
#endif

namespace {

constexpr std::size_t kB = kFpBytes;

std::vector<uint8_t> be_hex_to_le(const char* s) {
  std::vector<uint8_t> v = gt::from_hex(s);
  std::reverse(v.begin(), v.end());
  return v;
}

std::string le_to_be_hex(const uint8_t* p, std::size_t n) {
  std::string s;
  s.reserve(2 * n);
  const char* d = "0123456789abcdef";
  for (std::size_t i = n; i-- > 0;) {
    s.push_back(d[p[i] >> 4]);
    s.push_back(d[p[i] & 0x0Fu]);
  }
  return s;
}

void limbs_to_le(const Fp* x, uint8_t b[kB]) {
  for (std::size_t i = 0; i < kFpLimbs; ++i)
    for (std::size_t j = 0; j < 8; ++j) b[8 * i + j] = (uint8_t)(x->v[i] >> (8 * j));
}

/* Fixed-exponent exponentiation used for the Fermat check. */
void pow_public(Fp* out, const Fp* a, const uint64_t e[kFpLimbs]) {
  Fp r;
  fp_one(&r);
  for (int bit = 511; bit >= 0; --bit) {
    fp_sq(&r, &r);
    if ((e[(std::size_t)bit >> 6] >> ((unsigned)bit & 63)) & 1) fp_mul(&r, &r, a);
  }
  *out = r;
}

/* Little-endian comparison in big-endian (most significant) order. */
bool le_lt(const uint8_t* a, const uint8_t* b, std::size_t n) {
  for (std::size_t i = n; i-- > 0;) {
    if (a[i] != b[i]) return a[i] < b[i];
  }
  return false;
}

bool matches(const char* want, const uint8_t* got_le) {
  return le_to_be_hex(got_le, kB) == want;
}

void test_vectors() {
  const std::string path = std::string(GEODESIC_VECTORS_DIR) + "/sigma_fp.txt";
  FILE* f = std::fopen(path.c_str(), "rb");
  CHECK(f != nullptr);
  if (f == nullptr) return;

  char line[1024];
  int rows = 0;
  while (std::fgets(line, sizeof line, f) != nullptr) {
    if (line[0] == '#' || line[0] == '\n' || line[0] == '\0') continue;
    char ta[200], tb[200], ts[200], td[200], tp[200], ti[200], tq[200];
    if (std::sscanf(line, "%199s %199s %199s %199s %199s %199s %199s", ta, tb, ts,
                    td, tp, ti, tq) != 7)
      continue;
    ++rows;

    const std::vector<uint8_t> a = be_hex_to_le(ta);
    const std::vector<uint8_t> b = be_hex_to_le(tb);
    CHECK(a.size() == kB);
    CHECK(b.size() == kB);

    Fp A, B;
    CHECK(fp_from_bytes(&A, a.data()));
    CHECK(fp_from_bytes(&B, b.data()));

    uint8_t got[kB];
    Fp r;

    fp_add(&r, &A, &B);
    fp_to_bytes(got, &r);
    CHECK(matches(ts, got));

    fp_sub(&r, &A, &B);
    fp_to_bytes(got, &r);
    CHECK(matches(td, got));

    fp_mul(&r, &A, &B);
    fp_to_bytes(got, &r);
    CHECK(matches(tp, got));

    fp_inv(&r, &A);
    fp_to_bytes(got, &r);
    CHECK(matches(ti, got));

    fp_sq(&r, &A);
    fp_to_bytes(got, &r);
    CHECK(matches(tq, got));

    /* Canonical serialisation round-trips. */
    Fp A2;
    CHECK(fp_from_bytes(&A2, got)); /* got currently holds a^2 */
    fp_mul(&r, &A, &kOne);
    fp_to_bytes(got, &r);
    CHECK(fp_from_bytes(&A2, got));
    CHECK(fp_eq(&A2, &A));
  }
  std::fclose(f);
  CHECK(rows >= 18);
}

void test_edges() {
  uint8_t pb[kB], pm1[kB], pp1[kB];
  limbs_to_le(&kP, pb);
  Fp x;
  CHECK(!fp_from_bytes(&x, pb)); /* p itself is out of range. */

  std::memcpy(pm1, pb, kB);
  pm1[0] -= 1;
  CHECK(fp_from_bytes(&x, pm1));
  uint8_t got[kB];
  fp_to_bytes(got, &x);
  CHECK(std::memcmp(got, pm1, kB) == 0);

  std::memcpy(pp1, pb, kB);
  pp1[0] += 1;
  CHECK(!fp_from_bytes(&x, pp1));

  Fp z;
  fp_zero(&z);
  CHECK(fp_is_zero(&z));
  CHECK(!fp_is_zero(&kOne));
  CHECK(fp_eq(&z, &z));

  fp_set_u64(&x, 0);
  CHECK(fp_is_zero(&x));
  fp_set_u64(&x, 1);
  CHECK(fp_eq(&x, &kOne));
  fp_one(&z);
  CHECK(fp_eq(&z, &kOne));

  Fp three, four, twelve;
  fp_set_u64(&three, 3);
  fp_set_u64(&four, 4);
  fp_mul(&twelve, &three, &four);
  fp_to_bytes(got, &twelve);
  CHECK(got[0] == 12);
  for (std::size_t i = 1; i < kB; ++i) CHECK(got[i] == 0);

  fp_set_u64(&x, 0x1234567890ULL);
  Fp y, s;
  fp_sub(&y, &x, &x);
  CHECK(fp_is_zero(&y));
  fp_neg(&y, &x);
  fp_add(&s, &x, &y);
  CHECK(fp_is_zero(&s));

  Fp c1, c2;
  fp_set_u64(&c1, 3);
  fp_set_u64(&c2, 17);
  fp_cswap(&c1, &c2, 0);
  uint8_t h1[kB], h2[kB];
  fp_to_bytes(h1, &c1);
  fp_to_bytes(h2, &c2);
  CHECK(h1[0] == 3 && h2[0] == 17);
  fp_cswap(&c1, &c2, 1);
  fp_to_bytes(h1, &c1);
  fp_to_bytes(h2, &c2);
  CHECK(h1[0] == 17 && h2[0] == 3);
  fp_cswap(&c1, &c2, 2); /* masked to the low bit: no swap. */
  fp_to_bytes(h1, &c1);
  CHECK(h1[0] == 17);
}

void test_inv_and_fermat() {
  Fp a, inv, prod;
  for (int i = 0; i < 8; ++i) {
    CHECK(fp_random(&a));
    fp_inv(&inv, &a);
    fp_mul(&prod, &a, &inv);
    CHECK(fp_eq(&prod, &kOne));
  }

  uint64_t pm1[kFpLimbs];
  for (std::size_t i = 0; i < kFpLimbs; ++i) pm1[i] = kP.v[i];
  pm1[0] -= 1;
  Fp r;
  for (int i = 0; i < 4; ++i) {
    CHECK(fp_random(&a));
    pow_public(&r, &a, pm1);
    CHECK(fp_eq(&r, &kOne));
  }

  fp_zero(&a);
  pow_public(&r, &a, pm1);
  CHECK(fp_is_zero(&r));
  fp_inv(&r, &a);
  CHECK(fp_is_zero(&r));
}

void test_group_laws() {
  Fp a, b, c, l, r, t;
  for (int i = 0; i < 6; ++i) {
    CHECK(fp_random(&a));
    CHECK(fp_random(&b));
    CHECK(fp_random(&c));

    /* commutativity */
    fp_add(&l, &a, &b);
    fp_add(&r, &b, &a);
    CHECK(fp_eq(&l, &r));
    fp_mul(&l, &a, &b);
    fp_mul(&r, &b, &a);
    CHECK(fp_eq(&l, &r));

    /* associativity */
    fp_add(&t, &a, &b);
    fp_add(&l, &t, &c);
    fp_add(&t, &b, &c);
    fp_add(&r, &a, &t);
    CHECK(fp_eq(&l, &r));
    fp_mul(&t, &a, &b);
    fp_mul(&l, &t, &c);
    fp_mul(&t, &b, &c);
    fp_mul(&r, &a, &t);
    CHECK(fp_eq(&l, &r));

    /* distributivity */
    fp_add(&t, &b, &c);
    fp_mul(&l, &a, &t);
    fp_mul(&r, &a, &b);
    fp_mul(&t, &a, &c);
    fp_add(&r, &r, &t);
    CHECK(fp_eq(&l, &r));

    /* subtraction inverts addition */
    fp_sub(&t, &a, &b);
    fp_add(&t, &t, &b);
    CHECK(fp_eq(&t, &a));
  }
}

void test_random_sanity() {
  uint8_t pb[kB];
  limbs_to_le(&kP, pb);
  Fp first;
  bool distinct = false;
  CHECK(fp_random(&first));
  for (int i = 0; i < 40; ++i) {
    Fp x;
    CHECK(fp_random(&x));
    uint8_t b[kB];
    fp_to_bytes(b, &x);
    CHECK(le_lt(b, pb, kB)); /* canonical and below p */
    if (!fp_eq(&x, &first)) distinct = true;
  }
  CHECK(distinct);
}

} // namespace

int test_sigma_fp() {
  gt::begin_suite();
  test_vectors();
  test_edges();
  test_inv_and_fermat();
  test_group_laws();
  test_random_sanity();
  return gt::summary("sigma-fp");
}
