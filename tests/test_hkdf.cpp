/* HMAC-SHA3-256 and HKDF-SHA3-256 against independently generated vectors
 * (Python hashlib/hmac). The RFC 5869 cases are re-derived with SHA3-256 as
 * the hash, so the expected values are not copied from any published KAT. */
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "core/hkdf.h"
#include "harness.h"

using namespace geodesic::core;

namespace {

std::vector<uint8_t> rep(uint8_t b, std::size_t n) {
  return std::vector<uint8_t>(n, b);
}

/* HKDF test case: ikm, salt, info, expected prk, expected okm. */
struct HkdfCase {
  std::vector<uint8_t> ikm;
  std::vector<uint8_t> salt;
  std::vector<uint8_t> info;
  const char* prk_hex;
  const char* okm_hex;
};

void run_case(const HkdfCase& c, const char* what) {
  uint8_t prk[kHashBytes];
  hkdf_extract(prk, c.salt.empty() ? nullptr : c.salt.data(), c.salt.size(),
               c.ikm.empty() ? nullptr : c.ikm.data(), c.ikm.size());
  gt::check_hex(prk, sizeof prk, c.prk_hex, what);
  const std::size_t len = std::strlen(c.okm_hex) / 2;
  std::vector<uint8_t> okm(len);
  CHECK(hkdf_expand(okm.data(), okm.size(), prk,
                    c.info.empty() ? nullptr : c.info.data(), c.info.size()));
  gt::check_hex(okm.data(), okm.size(), c.okm_hex, what);
}

std::vector<uint8_t> range(uint8_t lo, uint8_t hi) {
  std::vector<uint8_t> v;
  for (unsigned i = lo; i <= hi; ++i) {
    v.push_back(static_cast<uint8_t>(i));
  }
  return v;
}

} // namespace

static void test_hmac_vector() {
  const std::vector<uint8_t> key(20, 0x0b);
  const char* msg = "Hi There";
  uint8_t out[kHashBytes];
  hmac_sha3_256(out, key.data(), key.size(),
                reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
  gt::check_hex(out, sizeof out,
                "ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb",
                "hmac-sha3-256");

  /* Incremental HMAC equals the one-shot version. */
  HmacSha3_256 h;
  h.init(key.data(), key.size());
  h.update(reinterpret_cast<const uint8_t*>(msg), 2);
  h.update(reinterpret_cast<const uint8_t*>(msg) + 2, std::strlen(msg) - 2);
  uint8_t inc[kHashBytes];
  h.finish(inc);
  CHECK(std::memcmp(inc, out, sizeof out) == 0);

  /* A key longer than one block is hashed first. */
  std::vector<uint8_t> long_key(200, 0xa5);
  uint8_t a[kHashBytes], b[kHashBytes];
  hmac_sha3_256(a, long_key.data(), long_key.size(),
                reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
  Sponge sp;
  sp.init(136, 0x06);
  sp.absorb(long_key.data(), long_key.size());
  sp.finalize();
  uint8_t hk[kHashBytes];
  sp.squeeze(hk, sizeof hk);
  hmac_sha3_256(b, hk, sizeof hk, reinterpret_cast<const uint8_t*>(msg),
                std::strlen(msg));
  CHECK(std::memcmp(a, b, sizeof a) == 0);
}

static void test_hkdf_vectors() {
  const HkdfCase tc1{rep(0x0b, 22),
                     range(0x00, 0x0c),
                     range(0xf0, 0xf9),
                     "7d4194836f7a113a44677abc825640ade07af1c1d69a9a4b109b280a8fe54ef0",
                     "0c5160501d65021deaf2c14f5abce04c5bd2635abceeba61c2edb6e8ed726749"
                     "00557728f2c9f2c4c179"};
  run_case(tc1, "hkdf tc1");

  const HkdfCase tc2{range(0x00, 0x4f),
                     range(0x60, 0xaf),
                     range(0xb0, 0xff),
                     "addf31835b49366ac27734104d9f1865c1c2e7c8a2ebc1fed712808e4eab677c",
                     "3dc251e66c75da6560405ec5ac10e17d851eedfbfdc13feafbec16964c25d021"
                     "bd971465a3e9c615f27769019e3f0407d84986fb0ba24e729c99834624baa21c"
                     "b623dc0098f430d52e18bbdf694df4edd8b2"};
  run_case(tc2, "hkdf tc2");

  const HkdfCase tc3{rep(0x0b, 22), {}, {},
                     "b899e6e4b88a35f9f5d618f48b424c313f9704012763eb6295414d673365928a",
                     "bc1342cdd75c05e8b0c3ae609ce4410684d197232875073499b30cdfe2de2853"
                     "c1c1bed63d725e885e78"};
  run_case(tc3, "hkdf tc3");

  const HkdfCase empty{{}, {}, {},
                       "e841c164e5b4f10c9f3985587962af72fd607a951196fc92fb3a5251941784ea",
                       "03528766ef876d43780aa9184829cf19cce94db86add5c2aa3e1ca2789a49044"};
  run_case(empty, "hkdf empty");
}

static void test_hkdf_limits() {
  uint8_t prk[kHashBytes] = {};
  std::vector<uint8_t> out(255 * kHashBytes);
  CHECK(hkdf_expand(out.data(), out.size(), prk, nullptr, 0));
  uint8_t one = 0;
  CHECK(hkdf_expand(&one, 1, prk, nullptr, 0));
  uint8_t zero_out[32];
  CHECK(hkdf_expand(zero_out, sizeof zero_out, prk, nullptr, 0));

  std::vector<uint8_t> too_long(255 * kHashBytes + 1);
  CHECK(!hkdf_expand(too_long.data(), too_long.size(), prk, nullptr, 0));

  /* A long info string exercises the multi-segment absorb path. */
  std::vector<uint8_t> info(300, 0x5a);
  uint8_t a[64], b[64];
  CHECK(hkdf(a, sizeof a, prk, sizeof prk, nullptr, 0, info.data(), info.size()));
  uint8_t ext[kHashBytes];
  hkdf_extract(ext, nullptr, 0, prk, sizeof prk);
  CHECK(hkdf_expand(b, sizeof b, ext, info.data(), info.size()));
  CHECK(std::memcmp(a, b, sizeof a) == 0);
}

int test_hkdf() {
  gt::begin_suite();
  test_hmac_vector();
  test_hkdf_vectors();
  test_hkdf_limits();
  return gt::summary("hkdf");
}
