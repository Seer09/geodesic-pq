#include "core/keccak.h"

#include <cstring>

#include "core/ct.h"

namespace geodesic::core {
namespace {

constexpr uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
    0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

/* Rotation offsets for A[x][y], stored at index x + 5*y. */
constexpr int RHO[25] = {
    0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14};

inline uint64_t rot(uint64_t x, int n) noexcept {
  return n == 0 ? x : ((x << n) | (x >> (64 - n)));
}

inline void keccak_f1600(uint64_t s[25]) noexcept {
  for (int round = 0; round < 24; ++round) {
    uint64_t c[5];
    for (int x = 0; x < 5; ++x) {
      c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    }
    uint64_t d[5];
    for (int x = 0; x < 5; ++x) {
      d[x] = c[(x + 4) % 5] ^ rot(c[(x + 1) % 5], 1);
    }
    for (int i = 0; i < 25; ++i) {
      s[i] ^= d[i % 5];
    }

    /* Rho and Pi: B[y][2x + 3y] <- rot(A[x][y], rho[x][y]) */
    uint64_t b[25];
    for (int x = 0; x < 5; ++x) {
      for (int y = 0; y < 5; ++y) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rot(s[x + 5 * y], RHO[x + 5 * y]);
      }
    }

    /* Chi */
    for (int y = 0; y < 5; ++y) {
      for (int x = 0; x < 5; ++x) {
        s[x + 5 * y] = b[x + 5 * y] ^
                       ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
      }
    }

    /* Iota */
    s[0] ^= RC[round];
  }
}

}  // namespace

void Sponge::init(unsigned rate_bytes, uint8_t ds_byte) noexcept {
  std::memset(s_, 0, sizeof s_);
  rate_ = rate_bytes;
  pos_ = 0;
  ds_ = ds_byte;
  squeezing_ = false;
}

void Sponge::xor_byte(unsigned i, uint8_t v) noexcept {
  s_[i / 8] ^= static_cast<uint64_t>(v) << (8 * (i % 8));
}

uint8_t Sponge::byte_at(unsigned i) const noexcept {
  return static_cast<uint8_t>(s_[i / 8] >> (8 * (i % 8)));
}

void Sponge::permute() noexcept { keccak_f1600(s_); }

void Sponge::absorb(const uint8_t* in, std::size_t len) noexcept {
  while (len != 0) {
    const std::size_t room = static_cast<std::size_t>(rate_ - pos_);
    const std::size_t take = (room < len) ? room : len;
    for (std::size_t i = 0; i < take; ++i) {
      xor_byte(pos_ + static_cast<unsigned>(i), in[i]);
    }
    pos_ += static_cast<unsigned>(take);
    in += take;
    len -= take;
    if (pos_ == rate_) {
      permute();
      pos_ = 0;
    }
  }
}

void Sponge::finalize() noexcept {
  if (squeezing_) {
    return;
  }
  xor_byte(pos_, ds_);
  xor_byte(rate_ - 1, 0x80);
  permute();
  pos_ = 0;
  squeezing_ = true;
}

void Sponge::squeeze(uint8_t* out, std::size_t len) noexcept {
  if (!squeezing_) {
    finalize();
  }
  while (len != 0) {
    if (pos_ == rate_) {
      permute();
      pos_ = 0;
    }
    const std::size_t avail = static_cast<std::size_t>(rate_ - pos_);
    const std::size_t take = (avail < len) ? avail : len;
    for (std::size_t i = 0; i < take; ++i) {
      out[i] = byte_at(pos_ + static_cast<unsigned>(i));
    }
    pos_ += static_cast<unsigned>(take);
    out += take;
    len -= take;
  }
}

void sha3_256(uint8_t out[32], const uint8_t* in, std::size_t len) noexcept {
  Sponge sp;
  sp.init(136, 0x06);
  sp.absorb(in, len);
  sp.finalize();
  sp.squeeze(out, 32);
}

void sha3_512(uint8_t out[64], const uint8_t* in, std::size_t len) noexcept {
  Sponge sp;
  sp.init(72, 0x06);
  sp.absorb(in, len);
  sp.finalize();
  sp.squeeze(out, 64);
}

void shake128(uint8_t* out, std::size_t outlen, const uint8_t* in,
              std::size_t inlen) noexcept {
  Sponge sp;
  sp.init(168, 0x1F);
  sp.absorb(in, inlen);
  sp.finalize();
  sp.squeeze(out, outlen);
}

void shake256(uint8_t* out, std::size_t outlen, const uint8_t* in,
              std::size_t inlen) noexcept {
  Sponge sp;
  sp.init(136, 0x1F);
  sp.absorb(in, inlen);
  sp.finalize();
  sp.squeeze(out, outlen);
}

}  // namespace geodesic::core
