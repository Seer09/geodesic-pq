/* CSIDH-512 class-group action: known answers against the reference
 * implementation's sample keys, plus group-action laws and the public-key
 * validator. */
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "harness.h"
#include "sigma/action.h"
#include "sigma/fp.h"
#include "sigma/mont.h"

using namespace geodesic::sigma;

#ifndef GEODESIC_VECTORS_DIR
#define GEODESIC_VECTORS_DIR "tests/vectors"
#endif

namespace {

bool read_file_hex(const std::string& name, std::vector<uint8_t>* out) {
  const std::string path = std::string(GEODESIC_VECTORS_DIR) + "/" + name;
  FILE* f = std::fopen(path.c_str(), "rb");
  if (f == nullptr) return false;
  std::vector<uint8_t> v;
  int hi = -1;
  for (;;) {
    const int c = std::fgetc(f);
    if (c == EOF) break;
    int d;
    if (c >= '0' && c <= '9') d = c - '0';
    else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
    else continue;
    if (hi < 0) {
      hi = d;
    } else {
      v.push_back((uint8_t)((hi << 4) | d));
      hi = -1;
    }
  }
  std::fclose(f);
  *out = std::move(v);
  return hi < 0;
}

struct Lcg {
  uint64_t s = 0x243f6a8885a308d3ULL;
  uint32_t next() {
    s = s * 6364136223846793005ULL + 1442695040888963407ULL;
    return (uint32_t)(s >> 33);
  }
  int digit(int max) {
    const uint32_t r = next() % (uint32_t)(2 * max + 1);
    return (int)r - max;
  }
};

void random_exponent(Exponent* e, Lcg* rng, int max) {
  for (std::size_t i = 0; i < kNumPrimes; ++i) e->digits[i] = (int8_t)rng->digit(max);
}

void begin(Fp* base) { fp_zero(base); }

void test_sample_keys() {
  for (int i = 1; i <= 4; ++i) {
    const std::string n = std::to_string(i);
    std::vector<uint8_t> sk, pk;
    CHECK(read_file_hex("csidh512_sample_" + n + ".sk", &sk));
    CHECK(read_file_hex("csidh512_sample_" + n + ".pk", &pk));
    if (sk.size() != kNumPrimes / 2 || pk.size() != kFpBytes) {
      CHECK(false);
      continue;
    }

    Exponent e;
    exponent_from_packed(&e, sk.data());

    Fp base, got;
    begin(&base);
    action(&got, &base, &e);

    uint8_t buf[kFpBytes];
    fp_to_bytes(buf, &got);
    CHECK(std::memcmp(buf, pk.data(), kFpBytes) == 0);
  }
}

void test_identity_and_aliasing() {
  Exponent e;
  exponent_zero(&e);

  Fp base, out;
  begin(&base);
  action(&out, &base, &e);
  CHECK(fp_is_zero(&out));

  Fp a;
  fp_set_u64(&a, 3);
  const Proj ac = {a, kOne};
  Fp x;
  CHECK(fp_random(&x));
  Proj p;
  p.x = x;
  p.z = kOne;
  uint64_t k[8] = {7, 0, 0, 0, 0, 0, 0, 0};
  Proj q1, q2;
  xmul(&q1, &ac, &p, k);
  q2 = p;
  xmul(&q2, &ac, &q2, k);
  CHECK(fp_eq(&q1.x, &q2.x) && fp_eq(&q1.z, &q2.z));
}

void test_group_laws() {
  Lcg rng;
  Fp base;
  begin(&base);

  for (int round = 0; round < 4; ++round) {
    Exponent e, f, sum, neg;
    random_exponent(&e, &rng, 2);
    random_exponent(&f, &rng, 2);
    for (std::size_t i = 0; i < kNumPrimes; ++i) {
      sum.digits[i] = (int8_t)(e.digits[i] + f.digits[i]);
      neg.digits[i] = (int8_t)(-e.digits[i]);
    }

    Fp ae, af, aef, afe, asum, ainv;
    action(&ae, &base, &e);
    action(&af, &base, &f);
    action(&aef, &af, &e);
    action(&afe, &ae, &f);
    action(&asum, &base, &sum);
    action(&ainv, &ae, &neg);

    CHECK(fp_eq(&aef, &afe)); /* commutativity */
    CHECK(fp_eq(&aef, &asum)); /* [e+f] = [e] * [f] */
    CHECK(fp_is_zero(&ainv)); /* [-e] inverts [e] */
  }
}

void test_validate() {
  Fp two, mtwo;
  fp_set_u64(&two, 2);
  fp_neg(&mtwo, &two);
  uint8_t buf[kFpBytes];

  fp_to_bytes(buf, &two);
  CHECK(!validate_bytes(buf));
  fp_to_bytes(buf, &mtwo);
  CHECK(!validate_bytes(buf));

  for (std::size_t i = 0; i < kFpBytes; ++i) buf[i] = 0xff;
  CHECK(!validate_bytes(buf)); /* A >= p */

  Fp base;
  begin(&base);
  fp_to_bytes(buf, &base);
  CHECK(validate_bytes(buf)); /* base curve */

  std::vector<uint8_t> pk;
  CHECK(read_file_hex("csidh512_sample_1.pk", &pk));
  if (pk.size() == kFpBytes) CHECK(validate_bytes(pk.data()));
}

} // namespace

int test_sigma_action() {
  gt::begin_suite();
  test_sample_keys();
  test_identity_and_aliasing();
  test_group_laws();
  test_validate();
  return gt::summary("sigma-action");
}
