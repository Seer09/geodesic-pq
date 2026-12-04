#include <cstring>

#include "core/keccak.h"
#include "harness.h"

using namespace geodesic::core;

namespace {

void sha3_256_str(const char* msg, const char* hex) {
  uint8_t out[32];
  sha3_256(out, reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
  gt::check_hex(out, sizeof out, hex, "sha3-256");
}

void sha3_512_str(const char* msg, const char* hex) {
  uint8_t out[64];
  sha3_512(out, reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
  gt::check_hex(out, sizeof out, hex, "sha3-512");
}

}  // namespace

int test_keccak() {
  gt::begin_suite();

  sha3_256_str("", "a7ffc6f8bf1ed76651c14756a061d662"
                   "f580ff4de43b49fa82d80a4b80f8434a");
  sha3_256_str("abc", "3a985da74fe225b2045c172d6bd390bd"
                      "855f086e3e9d525b46bfe24511431532");
  sha3_512_str("", "a69f73cca23a9ac5c8b567dc185a756e"
                   "97c982164fe25859e0d1dcc1475c80a6"
                   "15b2123af1f5f94c11e3e9402c3ac558"
                   "f500199d95b6d3e301758586281dcd26");
  sha3_512_str("abc", "b751850b1a57168a5693cd924b6b096e"
                      "08f621827444f70d884f5d0240d2712e"
                      "10e116e9192af3c91a7ec57647e39340"
                      "57340b4cf408d5a56592f8274eec53f0");

  uint8_t out[32];
  shake128(out, sizeof out, nullptr, 0);
  gt::check_hex(out, sizeof out, "7f9c2ba4e88f827d616045507605853e"
                                 "d73b8093f6efbc88eb1a6eacfa66ef26",
                "shake128(32)");
  shake256(out, sizeof out, nullptr, 0);
  gt::check_hex(out, sizeof out, "46b9dd2b0ba88d13233b3feb743eeb24"
                                 "3fcd52ea62b81b82b50c27646ed5762f",
                "shake256(32)");

  /* A long input that spans many blocks, absorbed in odd-sized chunks. */
  uint8_t msg[1000];
  uint64_t state = 0x243f6a8885a308d3ULL;
  for (std::size_t i = 0; i < sizeof msg; ++i) {
    state = state * 6364136223846793005ULL + 1442695040888963407ULL;
    msg[i] = static_cast<uint8_t>(state >> 56);
  }

  uint8_t one_shot[32];
  uint8_t chunked[32];
  sha3_256(one_shot, msg, sizeof msg);

  Sponge sp;
  sp.init(136, 0x06);
  std::size_t off = 0;
  while (off < sizeof msg) {
    std::size_t take = 7;
    if (take > sizeof msg - off) {
      take = sizeof msg - off;
    }
    sp.absorb(msg + off, take);
    off += take;
  }
  sp.finalize();
  sp.squeeze(chunked, sizeof chunked);
  CHECK(std::memcmp(one_shot, chunked, sizeof one_shot) == 0);

  /* Long XOF output must be identical whether squeezed at once or in pieces. */
  uint8_t xof_all[500];
  uint8_t xof_parts[500];
  shake256(xof_all, sizeof xof_all, msg, 137);

  Sponge long_sp;
  long_sp.init(136, 0x1F);
  long_sp.absorb(msg, 137);
  long_sp.finalize();
  off = 0;
  while (off < sizeof xof_parts) {
    std::size_t take = 13;
    if (take > sizeof xof_parts - off) {
      take = sizeof xof_parts - off;
    }
    long_sp.squeeze(xof_parts + off, take);
    off += take;
  }
  CHECK(std::memcmp(xof_all, xof_parts, sizeof xof_all) == 0);

  /* A one-byte input change must change the whole digest. */
  msg[0] ^= 1;
  uint8_t flipped[32];
  sha3_256(flipped, msg, sizeof msg);
  CHECK(std::memcmp(one_shot, flipped, sizeof one_shot) != 0);

  return gt::summary("keccak");
}
