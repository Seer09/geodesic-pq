/* Keccak-f[1600] sponge plus SHA3-256/512 and SHAKE128/256 (FIPS 202). */
#ifndef GEODESIC_CORE_KECCAK_H
#define GEODESIC_CORE_KECCAK_H

#include <cstddef>
#include <cstdint>

namespace geodesic::core {

/* Incremental sponge. Supports absorb-then-squeeze and arbitrarily long
 * XOF output. Rate is in bytes; ds_byte is the domain separation suffix. */
class Sponge {
 public:
  void init(unsigned rate_bytes, uint8_t ds_byte) noexcept;
  void absorb(const uint8_t* in, std::size_t len) noexcept;
  void finalize() noexcept;
  void squeeze(uint8_t* out, std::size_t len) noexcept;

 private:
  void permute() noexcept;
  void xor_byte(unsigned i, uint8_t v) noexcept;
  uint8_t byte_at(unsigned i) const noexcept;

  uint64_t s_[25] = {};
  unsigned rate_ = 0;
  unsigned pos_ = 0;
  uint8_t ds_ = 0;
  bool squeezing_ = false;
};

void sha3_256(uint8_t out[32], const uint8_t* in, std::size_t len) noexcept;
void sha3_512(uint8_t out[64], const uint8_t* in, std::size_t len) noexcept;
void shake128(uint8_t* out, std::size_t outlen, const uint8_t* in,
              std::size_t inlen) noexcept;
void shake256(uint8_t* out, std::size_t outlen, const uint8_t* in,
              std::size_t inlen) noexcept;

}  // namespace geodesic::core

#endif  // GEODESIC_CORE_KECCAK_H
