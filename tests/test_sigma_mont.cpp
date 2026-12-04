/* x-only Montgomery arithmetic and odd-degree isogenies, checked against
 * independent Python vectors (affine group law + full Velu sum) in
 * tests/vectors/sigma_mont.txt. */
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "harness.h"
#include "sigma/fp.h"
#include "sigma/mont.h"

using namespace geodesic::sigma;

#ifndef GEODESIC_VECTORS_DIR
#define GEODESIC_VECTORS_DIR "tests/vectors"
#endif

namespace {

constexpr std::size_t kB = kFpBytes;
constexpr std::size_t NL = kFpLimbs;

bool be_hex_to_fp(Fp* x, const char* s) {
  std::vector<uint8_t> v = gt::from_hex(s);
  std::reverse(v.begin(), v.end());
  if (v.size() > kB) return false;
  uint8_t buf[kB] = {0};
  std::memcpy(buf, v.data(), v.size());
  return fp_from_bytes(x, buf);
}

bool proj_x_matches(const Proj* q, const char* want_be) {
  Fp want, inv_z, got;
  if (!be_hex_to_fp(&want, want_be)) return false;
  fp_inv(&inv_z, &q->z);
  fp_mul(&got, &q->x, &inv_z);
  return fp_eq(&got, &want);
}

bool proj_eq(const Proj* a, const Proj* b) {
  Fp l, r;
  fp_mul(&l, &a->x, &b->z);
  fp_mul(&r, &b->x, &a->z);
  return fp_eq(&l, &r);
}

bool fp_bytes_eq(const Fp* x, const char* want_be) {
  Fp want;
  if (!be_hex_to_fp(&want, want_be)) return false;
  return fp_eq(x, &want);
}

bool is_infinity(const Proj* p) { return fp_is_zero(&p->z); }

bool scalar_from_hex(const char* s, uint64_t k[NL]) {
  std::vector<uint8_t> v = gt::from_hex(s);
  if (v.size() != kB) return false;
  std::reverse(v.begin(), v.end()); /* vectors store scalars big-endian */
  std::memcpy(k, v.data(), kB);
  return true;
}

Proj point(const Fp* x) {
  Proj p;
  p.x = *x;
  fp_one(&p.z);
  return p;
}

Proj curve(const Fp* a) {
  Proj A;
  A.x = *a;
  fp_one(&A.z);
  return A;
}

/* p + 1, the group order of E_A and of its quadratic twist. */
void cofactor_p_plus_1(uint64_t k[NL]) {
  for (std::size_t i = 0; i < NL; ++i) k[i] = kP.v[i];
  for (std::size_t i = 0; i < NL; ++i) {
    if (++k[i] != 0) break;
  }
}

/* Every point of E_A and of its twist is killed by p+1 (both orders p+1). */
void check_curve_order(const Proj* A) {
  uint64_t k[NL];
  cofactor_p_plus_1(k);
  for (int i = 0; i < 4; ++i) {
    Fp x;
    CHECK(fp_random(&x));
    Proj p = point(&x), q;
    xmul(&q, A, &p, k);
    CHECK(is_infinity(&q));
  }
}

void test_vectors() {
  const std::string path = std::string(GEODESIC_VECTORS_DIR) + "/sigma_mont.txt";
  FILE* f = std::fopen(path.c_str(), "rb");
  CHECK(f != nullptr);
  if (f == nullptr) return;

  char line[2048];
  int mul_rows = 0, iso_rows = 0;
  while (std::fgets(line, sizeof line, f) != nullptr) {
    if (line[0] == '#' || line[0] == '\n' || line[0] == '\0') continue;

    char kind[16];
    if (std::sscanf(line, "%15s", kind) != 1) continue;

    if (std::strcmp(kind, "mul") == 0) {
      char ta[200], tp[200], tk[200], tq[200];
      CHECK(std::sscanf(line, "%*s %199s %199s %199s %199s", ta, tp, tk, tq) == 4);
      ++mul_rows;

      Fp A, x;
      uint64_t k[NL];
      CHECK(be_hex_to_fp(&A, ta));
      CHECK(be_hex_to_fp(&x, tp));
      CHECK(scalar_from_hex(tk, k));

      const Proj Ac = curve(&A);
      const Proj P = point(&x);
      Proj q;
      xmul(&q, &Ac, &P, k);
      CHECK(proj_x_matches(&q, tq));
    } else if (std::strcmp(kind, "iso") == 0) {
      char tq[32], ta[200], tk[200], tp[200], tao[200], txo[200];
      CHECK(std::sscanf(line, "%*s %31s %199s %199s %199s %199s %199s", tq, ta, tk, tp,
                        tao, txo) == 6);
      ++iso_rows;
      const unsigned long ell = std::strtoul(tq, nullptr, 10);
      CHECK(ell >= 3 && (ell & 1) == 1);

      Fp A, kx, px;
      CHECK(be_hex_to_fp(&A, ta));
      CHECK(be_hex_to_fp(&kx, tk));
      CHECK(be_hex_to_fp(&px, tp));

      Proj Ac = curve(&A);
      Proj P = point(&px);
      const Proj K = point(&kx);

      xisog(&Ac, &P, &K, (uint64_t)ell);

      /* The codomain coefficient is A.x/A.z; published values are affine. */
      Fp inv_z, aout, xout;
      fp_inv(&inv_z, &Ac.z);
      fp_mul(&aout, &Ac.x, &inv_z);
      CHECK(fp_bytes_eq(&aout, tao));
      CHECK(proj_x_matches(&P, txo));

      /* The kernel point maps to infinity, and the codomain is unchanged by
       * what is being pushed through the isogeny. */
      Proj A2 = curve(&A);
      Proj P2 = K;
      xisog(&A2, &P2, &K, (uint64_t)ell);
      CHECK(is_infinity(&P2));
      fp_inv(&inv_z, &A2.z);
      fp_mul(&xout, &A2.x, &inv_z);
      CHECK(fp_eq(&xout, &aout));

      /* The codomain still has order p+1. */
      check_curve_order(&Ac);
    }
  }
  std::fclose(f);
  CHECK(mul_rows >= 6);
  CHECK(iso_rows >= 5);
}

void test_dbl_add_consistency() {
  Fp A;
  fp_set_u64(&A, 3);
  const Proj Ac = curve(&A);
  Fp x;
  CHECK(fp_random(&x));
  const Proj P = point(&x);

  Proj p2, p3, d, s;
  xdbl(&p2, &Ac, &P);
  /* [3]P = P + [2]P, whose difference is P. */
  xadd(&p3, &P, &p2, &P);

  uint64_t k2[NL] = {2, 0, 0, 0, 0, 0, 0, 0};
  uint64_t k3[NL] = {3, 0, 0, 0, 0, 0, 0, 0};
  uint64_t k4[NL] = {4, 0, 0, 0, 0, 0, 0, 0};
  Proj q2, q3, q4;
  xmul(&q2, &Ac, &P, k2);
  xmul(&q3, &Ac, &P, k3);
  xmul(&q4, &Ac, &P, k4);
  CHECK(proj_eq(&p2, &q2));
  CHECK(proj_eq(&p3, &q3));

  /* Combined doubling/addition: [2]P and P + [3]P = [4]P, difference [2]P. */
  xdbladd(&d, &s, &P, &p3, &p2, &Ac);
  CHECK(proj_eq(&d, &q2));
  CHECK(proj_eq(&s, &q4));
}

} // namespace

int test_sigma_mont() {
  gt::begin_suite();
  test_vectors();
  test_dbl_add_consistency();
  return gt::summary("sigma-mont");
}
