#include "dem/chacha20.h"

#include <cstring>

#include "core/ct.h"

namespace geodesic::dem {
namespace {

using geodesic::core::load32_le;
using geodesic::core::rotl32;
using geodesic::core::store32_le;

constexpr uint32_t SIGMA0 = 0x61707865u;  /* "expa" */
constexpr uint32_t SIGMA1 = 0x3320646eu;  /* "nd 3" */
constexpr uint32_t SIGMA2 = 0x79622d32u;  /* "2-by" */
constexpr uint32_t SIGMA3 = 0x6b206574u;  /* "te k" */

inline void quarter_round(uint32_t& a, uint32_t& b, uint32_t& c,
                          uint32_t& d) noexcept {
  a += b; d ^= a; d = rotl32(d, 16);
  c += d; b ^= c; b = rotl32(b, 12);
  a += b; d ^= a; d = rotl32(d, 8);
  c += d; b ^= c; b = rotl32(b, 7);
}

}  // namespace

void chacha20_block(uint8_t out[64], const uint8_t key[32], uint32_t counter,
                    const uint8_t nonce[12]) noexcept {
  uint32_t in[16];
  in[0] = SIGMA0;
  in[1] = SIGMA1;
  in[2] = SIGMA2;
  in[3] = SIGMA3;
  for (int i = 0; i < 8; ++i) {
    in[4 + i] = load32_le(key + 4 * i);
  }
  in[12] = counter;
  for (int i = 0; i < 3; ++i) {
    in[13 + i] = load32_le(nonce + 4 * i);
  }

  uint32_t x[16];
  for (int i = 0; i < 16; ++i) {
    x[i] = in[i];
  }

  for (int double_round = 0; double_round < 10; ++double_round) {
    quarter_round(x[0], x[4], x[8], x[12]);
    quarter_round(x[1], x[5], x[9], x[13]);
    quarter_round(x[2], x[6], x[10], x[14]);
    quarter_round(x[3], x[7], x[11], x[15]);
    quarter_round(x[0], x[5], x[10], x[15]);
    quarter_round(x[1], x[6], x[11], x[12]);
    quarter_round(x[2], x[7], x[8], x[13]);
    quarter_round(x[3], x[4], x[9], x[14]);
  }

  for (int i = 0; i < 16; ++i) {
    store32_le(out + 4 * i, x[i] + in[i]);
  }
  core::secure_zero(x, sizeof x);
  core::secure_zero(in, sizeof in);
}

void chacha20_xor(uint8_t* out, const uint8_t* in, std::size_t len,
                  const uint8_t key[32], uint32_t counter,
                  const uint8_t nonce[12]) noexcept {
  uint8_t ks[64];
  std::size_t off = 0;
  while (off < len) {
    chacha20_block(ks, key, counter, nonce);
    const std::size_t take = ((len - off) < 64) ? (len - off) : 64;
    for (std::size_t i = 0; i < take; ++i) {
      out[off + i] = static_cast<uint8_t>(in[off + i] ^ ks[i]);
    }
    off += take;
    ++counter;
  }
  core::secure_zero(ks, sizeof ks);
}

}  // namespace geodesic::dem
