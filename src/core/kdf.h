/* PBKDF2-HMAC-SHA3-256 (RFC 8018, section 5.2), used only to stretch a
 * passphrase into the encryption key of the sealed secret-key file format.
 * It is not part of the KEM, the container or the Sigma layer: those derive
 * keys from uniformly random shared secrets and never from a person.
 *
 * PBKDF2 is a pure work factor with no memory hardness, so the sealed
 * keyfile format treats it as one line of defence among several; see
 * docs/spec.md, "Sealed secret-key file".
 */
#ifndef GEODESIC_CORE_KDF_H
#define GEODESIC_CORE_KDF_H

#include <cstddef>
#include <cstdint>

namespace geodesic::core {

/* 255 blocks of 32 bytes. Far above every key size this library uses and
 * well inside the RFC 8018 limit (2^32 - 1 blocks). */
inline constexpr std::size_t kPbkdf2MaxBytes = 32 * 255;

/* outlen bytes of PBKDF2 with HMAC-SHA3-256. iterations must be at least 1.
 * Returns false for iterations == 0, outlen > kPbkdf2MaxBytes, or a null
 * output with non-zero outlen. pass/salt may be null only with length 0. */
bool pbkdf2_sha3_256(uint8_t* out, std::size_t outlen, const uint8_t* pass,
                     std::size_t passlen, const uint8_t* salt,
                     std::size_t saltlen, uint32_t iterations) noexcept;

} // namespace geodesic::core

#endif // GEODESIC_CORE_KDF_H