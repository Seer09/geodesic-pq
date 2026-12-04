/* ChaCha20 stream cipher (RFC 8439). */
#ifndef GEODESIC_DEM_CHACHA20_H
#define GEODESIC_DEM_CHACHA20_H

#include <cstddef>
#include <cstdint>

namespace geodesic::dem {

/* Produces one 64-byte keystream block. */
void chacha20_block(uint8_t out[64], const uint8_t key[32], uint32_t counter,
                    const uint8_t nonce[12]) noexcept;

/* out[i] = in[i] ^ keystream[i], starting at the given block counter.
 * out and in may alias. in may not be null when len is non-zero. */
void chacha20_xor(uint8_t* out, const uint8_t* in, std::size_t len,
                  const uint8_t key[32], uint32_t counter,
                  const uint8_t nonce[12]) noexcept;

}  // namespace geodesic::dem

#endif  // GEODESIC_DEM_CHACHA20_H
