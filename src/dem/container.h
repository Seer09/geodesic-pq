/* GEODESIC-PQ container: hybrid KEM + chunked ChaCha20-Poly1305 DEM.
 *
 * Layout (all integers little-endian):
 *   offset  size  field
 *   0       8     magic "GEODESIC"
 *   8       1     version = 1
 *   9       1     profile = 1 (ML-KEM-768 + X25519)
 *   10      2     reserved = 0
 *   12      1120  hybrid KEM ciphertext
 *   1132    8     salt
 *   1140    ...   chunks (each ciphertext followed by a 16-byte tag)
 *
 * Key schedule: prk = HKDF-Extract(salt, ss);
 *   key = HKDF-Expand(prk, "GEODESIC-PQ DEM v1 key", 32);
 *   nonce(i) = 00000000 || LE64(i).
 *
 * Chunk i is sealed with AAD = header || LE64(i) || final. Every chunk but
 * the last is exactly kChunkBytes long; the last one is strictly shorter
 * (possibly 0 bytes, only the tag), so a reader recognises it by length and
 * a truncated file fails authentication. A plaintext length that is a
 * multiple of kChunkBytes ends with an empty final chunk for the same
 * reason. */
#ifndef GEODESIC_DEM_CONTAINER_H
#define GEODESIC_DEM_CONTAINER_H

#include <cstddef>
#include <cstdint>

#include "kem/hybrid.h"

namespace geodesic::dem {

inline constexpr std::size_t kChunkBytes = 64 * 1024;
inline constexpr std::size_t kTagBytes = 16;
inline constexpr std::size_t kSaltBytes = 8;
inline constexpr std::size_t kHeaderBytes =
    8 + 1 + 1 + 2 + kem::HYBRID_CT_BYTES + kSaltBytes;

static_assert(kHeaderBytes == 1140);

/* Upper bound on the sealed size for inlen plaintext bytes. */
size_t container_bound(std::size_t inlen) noexcept;

/* Seals with a fresh hybrid encapsulation under pk. Returns false when pk is
 * invalid or outcap is too small. */
bool container_seal(uint8_t* out, std::size_t outcap, std::size_t* outlen,
                    const uint8_t* in, std::size_t inlen,
                    const uint8_t* pk) noexcept;

/* Opens and authenticates a container. Returns false on a bad header, an
 * invalid KEM ciphertext or any authentication failure; out is unspecified
 * in that case. */
bool container_open(uint8_t* out, std::size_t outcap, std::size_t* outlen,
                    const uint8_t* in, std::size_t inlen,
                    const uint8_t* sk) noexcept;

/* Framing layer exposed for tests and for callers that run their own KEM.
 * The caller supplies the KEM ciphertext that goes into the header, the salt
 * and the shared secret the DEM key is derived from. */
bool container_seal_framed(uint8_t* out, std::size_t outcap,
                           std::size_t* outlen, const uint8_t* in,
                           std::size_t inlen,
                           const uint8_t kem_ct[kem::HYBRID_CT_BYTES],
                           const uint8_t salt[kSaltBytes],
                           const uint8_t ss[32]) noexcept;
bool container_open_framed(uint8_t* out, std::size_t outcap,
                           std::size_t* outlen, const uint8_t* in,
                           std::size_t inlen, const uint8_t ss[32]) noexcept;

} // namespace geodesic::dem

#endif // GEODESIC_DEM_CONTAINER_H
