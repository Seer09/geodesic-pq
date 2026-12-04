/* ChaCha20-Poly1305 AEAD (RFC 8439), plus the chunked container framing
 * used by the GEODESIC data encapsulation mechanism. */
#ifndef GEODESIC_DEM_AEAD_H
#define GEODESIC_DEM_AEAD_H

#include <cstddef>
#include <cstdint>

namespace geodesic::dem {

constexpr std::size_t kKeyLen = 32;
constexpr std::size_t kNonceLen = 12;
constexpr std::size_t kTagLen = 16;

/* Seals ptlen bytes from pt into ct and writes the 16-byte tag.
 * out and pt may alias; aad may be null when aadlen is zero. */
void aead_seal(uint8_t* ct, uint8_t tag[kTagLen], const uint8_t key[kKeyLen],
               const uint8_t nonce[kNonceLen], const uint8_t* aad,
               std::size_t aadlen, const uint8_t* pt, std::size_t ptlen) noexcept;

/* Verifies the tag before writing any plaintext. Returns true and fills pt
 * (ptlen bytes) when the tag is valid, false otherwise. */
bool aead_open(uint8_t* pt, const uint8_t key[kKeyLen],
               const uint8_t nonce[kNonceLen], const uint8_t* aad,
               std::size_t aadlen, const uint8_t* ct, std::size_t ctlen,
               const uint8_t tag[kTagLen]) noexcept;

}  // namespace geodesic::dem

#endif  // GEODESIC_DEM_AEAD_H
