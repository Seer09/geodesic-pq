#include <cstring>
#include <string>
#include <vector>

#include "ecc/curve25519.h"
#include "harness.h"

using namespace geodesic::ecc;

namespace {

std::vector<uint8_t> hex(const char* s) { return gt::from_hex(s); }

/* RFC 7748 section 5.2, the two single-shot X25519 vectors. */
void test_rfc7748_vectors() {
  const std::vector<uint8_t> s1 = hex(
      "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
  const std::vector<uint8_t> u1 = hex(
      "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
  uint8_t out[32];
  x25519(out, s1.data(), u1.data());
  gt::check_hex(out, sizeof out,
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
                "x25519 rfc7748 #1");

  const std::vector<uint8_t> s2 = hex(
      "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
  const std::vector<uint8_t> u2 = hex(
      "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
  x25519(out, s2.data(), u2.data());
  gt::check_hex(out, sizeof out,
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
                "x25519 rfc7748 #2");
}

/* RFC 7748 section 5.2 iterative test: k, u <- X25519(k, u), k. */
void test_rfc7748_iterated() {
  uint8_t k[32] = {0};
  uint8_t u[32] = {0};
  k[0] = 9;
  u[0] = 9;
  for (int i = 0; i < 1000; ++i) {
    uint8_t out[32];
    x25519(out, k, u);
    std::memcpy(u, k, 32);
    std::memcpy(k, out, 32);
    if (i == 0) {
      gt::check_hex(k, sizeof k,
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
                    "x25519 iter 1");
    }
  }
  gt::check_hex(k, sizeof k,
                "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
                "x25519 iter 1000");
}

/* RFC 7748 section 6.1: Alice and Bob agree on a shared secret. */
void test_rfc7748_diffie_hellman() {
  const std::vector<uint8_t> a = hex(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const std::vector<uint8_t> b = hex(
      "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  uint8_t pub_a[32], pub_b[32];
  x25519_base(pub_a, a.data());
  x25519_base(pub_b, b.data());
  gt::check_hex(pub_a, sizeof pub_a,
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                "x25519 alice public");
  gt::check_hex(pub_b, sizeof pub_b,
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
                "x25519 bob public");

  uint8_t k_ab[32], k_ba[32];
  x25519(k_ab, a.data(), pub_b);
  x25519(k_ba, b.data(), pub_a);
  CHECK(std::memcmp(k_ab, k_ba, 32) == 0);
  gt::check_hex(k_ab, sizeof k_ab,
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
                "x25519 shared secret");
}

/* The top bit of the u-coordinate and the clamped scalar bits carry no
 * information: RFC 7748 section 5 requires both to be ignored. */
void test_clamping_and_top_bit() {
  const std::vector<uint8_t> s = hex(
      "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
  const std::vector<uint8_t> u = hex(
      "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
  uint8_t ref[32];
  x25519(ref, s.data(), u.data());

  std::vector<uint8_t> u2 = u;
  u2[31] |= 0x80;
  uint8_t out[32];
  x25519(out, s.data(), u2.data());
  CHECK(std::memcmp(out, ref, 32) == 0);

  std::vector<uint8_t> s2 = s;
  s2[0] |= 0x07;
  s2[31] |= 0x80;
  x25519(out, s2.data(), u.data());
  CHECK(std::memcmp(out, ref, 32) == 0);
}

/* A small-order u-coordinate yields the all-zero output rather than an
 * error; rejecting it is the caller's job. */
void test_small_order() {
  const std::vector<uint8_t> s = hex(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  uint8_t zero_u[32] = {0};
  uint8_t out[32];
  x25519(out, s.data(), zero_u);
  uint8_t acc = 0;
  for (int i = 0; i < 32; ++i) acc |= out[i];
  CHECK(acc == 0);
}

} // namespace

int test_curve25519() {
  gt::begin_suite();
  test_rfc7748_vectors();
  test_rfc7748_iterated();
  test_rfc7748_diffie_hellman();
  test_clamping_and_top_bit();
  test_small_order();
  return gt::summary("curve25519");
}