#include "dem/poly1305.h"

#include <cstring>

#include "core/ct.h"

namespace geodesic::dem {
namespace {

using geodesic::core::load32_le;
using geodesic::core::store32_le;

constexpr uint32_t HIBIT = 1u << 24; /* bit 128 of a 130-bit accumulator */

}  // namespace

void Poly1305::init(const uint8_t key[32]) noexcept {
  const uint32_t t0 = load32_le(key + 0);
  const uint32_t t1 = load32_le(key + 4);
  const uint32_t t2 = load32_le(key + 8);
  const uint32_t t3 = load32_le(key + 12);

  /* Clamp r and split it into five 26-bit limbs. */
  r_[0] = t0 & 0x3ffffffu;
  r_[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03u;
  r_[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ffu;
  r_[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fffu;
  r_[4] = (t3 >> 8) & 0x00fffffu;

  pad_[0] = load32_le(key + 16);
  pad_[1] = load32_le(key + 20);
  pad_[2] = load32_le(key + 24);
  pad_[3] = load32_le(key + 28);

  h_[0] = 0;
  h_[1] = 0;
  h_[2] = 0;
  h_[3] = 0;
  h_[4] = 0;
  leftover_ = 0;
  std::memset(buf_, 0, sizeof buf_);
}

void Poly1305::blocks(const uint8_t* m, std::size_t bytes,
                      uint32_t hibit) noexcept {
  const uint32_t r0 = r_[0];
  const uint32_t r1 = r_[1];
  const uint32_t r2 = r_[2];
  const uint32_t r3 = r_[3];
  const uint32_t r4 = r_[4];
  const uint32_t s1 = r1 * 5;
  const uint32_t s2 = r2 * 5;
  const uint32_t s3 = r3 * 5;
  const uint32_t s4 = r4 * 5;

  uint32_t h0 = h_[0];
  uint32_t h1 = h_[1];
  uint32_t h2 = h_[2];
  uint32_t h3 = h_[3];
  uint32_t h4 = h_[4];
  uint32_t c = 0;

  while (bytes >= 16) {
    h0 += load32_le(m + 0) & 0x3ffffffu;
    h1 += (load32_le(m + 3) >> 2) & 0x3ffffffu;
    h2 += (load32_le(m + 6) >> 4) & 0x3ffffffu;
    h3 += (load32_le(m + 9) >> 6) & 0x3ffffffu;
    h4 += (load32_le(m + 12) >> 8) | hibit;

    uint64_t d0 = static_cast<uint64_t>(h0) * r0 +
                  static_cast<uint64_t>(h1) * s4 +
                  static_cast<uint64_t>(h2) * s3 +
                  static_cast<uint64_t>(h3) * s2 +
                  static_cast<uint64_t>(h4) * s1;
    uint64_t d1 = static_cast<uint64_t>(h0) * r1 +
                  static_cast<uint64_t>(h1) * r0 +
                  static_cast<uint64_t>(h2) * s4 +
                  static_cast<uint64_t>(h3) * s3 +
                  static_cast<uint64_t>(h4) * s2;
    uint64_t d2 = static_cast<uint64_t>(h0) * r2 +
                  static_cast<uint64_t>(h1) * r1 +
                  static_cast<uint64_t>(h2) * r0 +
                  static_cast<uint64_t>(h3) * s4 +
                  static_cast<uint64_t>(h4) * s3;
    uint64_t d3 = static_cast<uint64_t>(h0) * r3 +
                  static_cast<uint64_t>(h1) * r2 +
                  static_cast<uint64_t>(h2) * r1 +
                  static_cast<uint64_t>(h3) * r0 +
                  static_cast<uint64_t>(h4) * s4;
    uint64_t d4 = static_cast<uint64_t>(h0) * r4 +
                  static_cast<uint64_t>(h1) * r3 +
                  static_cast<uint64_t>(h2) * r2 +
                  static_cast<uint64_t>(h3) * r1 +
                  static_cast<uint64_t>(h4) * r0;

    c = static_cast<uint32_t>(d0 >> 26);
    h0 = static_cast<uint32_t>(d0) & 0x3ffffffu;
    d1 += c;
    c = static_cast<uint32_t>(d1 >> 26);
    h1 = static_cast<uint32_t>(d1) & 0x3ffffffu;
    d2 += c;
    c = static_cast<uint32_t>(d2 >> 26);
    h2 = static_cast<uint32_t>(d2) & 0x3ffffffu;
    d3 += c;
    c = static_cast<uint32_t>(d3 >> 26);
    h3 = static_cast<uint32_t>(d3) & 0x3ffffffu;
    d4 += c;
    c = static_cast<uint32_t>(d4 >> 26);
    h4 = static_cast<uint32_t>(d4) & 0x3ffffffu;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffffu;
    h1 += c;

    m += 16;
    bytes -= 16;
  }

  h_[0] = h0;
  h_[1] = h1;
  h_[2] = h2;
  h_[3] = h3;
  h_[4] = h4;
}

void Poly1305::update(const uint8_t* m, std::size_t len) noexcept {
  if (leftover_ != 0) {
    std::size_t want = 16 - leftover_;
    if (want > len) {
      want = len;
    }
    std::memcpy(buf_ + leftover_, m, want);
    leftover_ += want;
    m += want;
    len -= want;
    if (leftover_ == 16) {
      blocks(buf_, 16, HIBIT);
      leftover_ = 0;
    }
  }
  if (len >= 16) {
    const std::size_t bulk = len & ~static_cast<std::size_t>(15);
    blocks(m, bulk, HIBIT);
    m += bulk;
    len -= bulk;
  }
  if (len != 0) {
    std::memcpy(buf_, m, len);
    leftover_ = len;
  }
}

void Poly1305::finish(uint8_t tag[16]) noexcept {
  if (leftover_ != 0) {
    std::size_t i = leftover_;
    buf_[i] = 1;
    ++i;
    while (i < 16) {
      buf_[i] = 0;
      ++i;
    }
    blocks(buf_, 16, 0);
  }

  uint32_t h0 = h_[0];
  uint32_t h1 = h_[1];
  uint32_t h2 = h_[2];
  uint32_t h3 = h_[3];
  uint32_t h4 = h_[4];
  uint32_t c = 0;

  c = h1 >> 26;
  h1 &= 0x3ffffffu;
  h2 += c;
  c = h2 >> 26;
  h2 &= 0x3ffffffu;
  h3 += c;
  c = h3 >> 26;
  h3 &= 0x3ffffffu;
  h4 += c;
  c = h4 >> 26;
  h4 &= 0x3ffffffu;
  h0 += c * 5;
  c = h0 >> 26;
  h0 &= 0x3ffffffu;
  h1 += c;

  /* Compute h - p and select it when h >= p, without branching on secrets. */
  uint32_t g0 = h0 + 5;
  c = g0 >> 26;
  g0 &= 0x3ffffffu;
  uint32_t g1 = h1 + c;
  c = g1 >> 26;
  g1 &= 0x3ffffffu;
  uint32_t g2 = h2 + c;
  c = g2 >> 26;
  g2 &= 0x3ffffffu;
  uint32_t g3 = h3 + c;
  c = g3 >> 26;
  g3 &= 0x3ffffffu;
  uint32_t g4 = h4 + c - (1u << 26);

  uint32_t mask = (g4 >> 31) - 1u;
  g0 &= mask;
  g1 &= mask;
  g2 &= mask;
  g3 &= mask;
  g4 &= mask;
  mask = ~mask;
  h0 = (h0 & mask) | g0;
  h1 = (h1 & mask) | g1;
  h2 = (h2 & mask) | g2;
  h3 = (h3 & mask) | g3;
  h4 = (h4 & mask) | g4;

  /* Serialise the 130-bit value into four 32-bit words. */
  h0 = (h0 | (h1 << 26)) & 0xffffffffu;
  h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
  h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
  h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

  /* tag = (h + s) mod 2^128 */
  uint64_t f = static_cast<uint64_t>(h0) + pad_[0];
  h0 = static_cast<uint32_t>(f);
  f >>= 32;
  f += static_cast<uint64_t>(h1) + pad_[1];
  h1 = static_cast<uint32_t>(f);
  f >>= 32;
  f += static_cast<uint64_t>(h2) + pad_[2];
  h2 = static_cast<uint32_t>(f);
  f >>= 32;
  f += static_cast<uint64_t>(h3) + pad_[3];
  h3 = static_cast<uint32_t>(f);

  store32_le(tag + 0, h0);
  store32_le(tag + 4, h1);
  store32_le(tag + 8, h2);
  store32_le(tag + 12, h3);

  core::secure_zero(buf_, sizeof buf_);
  leftover_ = 0;
}

}  // namespace geodesic::dem
