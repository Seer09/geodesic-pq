/* Poly1305 one-time authenticator (RFC 8439), 32-bit limbs. */
#ifndef GEODESIC_DEM_POLY1305_H
#define GEODESIC_DEM_POLY1305_H

#include <cstddef>
#include <cstdint>

namespace geodesic::dem {

class Poly1305 {
 public:
  /* key is r || s, 32 bytes, used for exactly one message. */
  void init(const uint8_t key[32]) noexcept;
  void update(const uint8_t* m, std::size_t len) noexcept;
  void finish(uint8_t tag[16]) noexcept;

 private:
  void blocks(const uint8_t* m, std::size_t bytes, uint32_t hibit) noexcept;

  uint32_t r_[5] = {};
  uint32_t h_[5] = {};
  uint32_t pad_[4] = {};
  uint8_t buf_[16] = {};
  std::size_t leftover_ = 0;
};

}  // namespace geodesic::dem

#endif  // GEODESIC_DEM_POLY1305_H
