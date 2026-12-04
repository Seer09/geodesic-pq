/* HMAC-SHA3-256 (RFC 2104) and HKDF-SHA3-256 (RFC 5869) with SHA3-256 as
 * the underlying hash. SHA3-256 has rate 136 bytes, so the HMAC block size
 * is 136. HKDF is used only for key derivation and domain separation of
 * the hybrid KEM; it is never in the Sigma (isogeny) path. */
#ifndef GEODESIC_CORE_HKDF_H
#define GEODESIC_CORE_HKDF_H

#include <cstddef>
#include <cstdint>

#include "core/keccak.h"

namespace geodesic::core {

inline constexpr std::size_t kHmacBlockBytes = 136;
inline constexpr std::size_t kHashBytes = 32;

/* Incremental HMAC so HKDF-Expand can absorb several segments without
 * building the message in a buffer. */
class HmacSha3_256 {
 public:
  void init(const uint8_t* key, std::size_t keylen) noexcept;
  void update(const uint8_t* data, std::size_t len) noexcept;
  void finish(uint8_t out[kHashBytes]) noexcept;

 private:
  Sponge inner_;
  uint8_t opad_[kHmacBlockBytes] = {};
};

void hmac_sha3_256(uint8_t out[kHashBytes], const uint8_t* key,
                   std::size_t keylen, const uint8_t* msg,
                   std::size_t msglen) noexcept;

/* HKDF-Extract: prk = HMAC(salt, ikm); a null/empty salt is all zeros. */
void hkdf_extract(uint8_t prk[kHashBytes], const uint8_t* salt,
                  std::size_t saltlen, const uint8_t* ikm,
                  std::size_t ikmlen) noexcept;

/* HKDF-Expand. Returns false when len > 255*32 (the RFC 5869 limit). */
bool hkdf_expand(uint8_t* out, std::size_t len, const uint8_t prk[kHashBytes],
                 const uint8_t* info, std::size_t infolen) noexcept;

/* Extract-then-Expand in one call. Returns false only on the Expand limit. */
bool hkdf(uint8_t* out, std::size_t len, const uint8_t* ikm,
          std::size_t ikmlen, const uint8_t* salt, std::size_t saltlen,
          const uint8_t* info, std::size_t infolen) noexcept;

} // namespace geodesic::core

#endif // GEODESIC_CORE_HKDF_H
