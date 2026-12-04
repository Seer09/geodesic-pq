/* Sealed secret-key file: a wire-format secret key encrypted at rest under
 * a passphrase. This protects a key file on disk; it is not a protocol
 * message and is never sent over a link.
 *
 * Layout, all integers little-endian:
 *   offset  size  field
 *   0       11    magic "GEODESIC-SK" (format named by version)
 *   11      1     version = 1
 *   12      4     PBKDF2-HMAC-SHA3-256 iteration count (>= 1)
 *   16      16    salt
 *   32      12    ChaCha20-Poly1305 nonce
 *   44      16    tag
 *   60      ...   ciphertext (the raw secret key bytes)
 *
 * key = PBKDF2-HMAC-SHA3-256(passphrase, salt, iterations, 32)
 * AAD = header[0..43] (magic, version, iteration count, salt, nonce), so the
 *       KDF parameters and nonce are bound to the ciphertext. The tag field
 *       is authenticated by the AEAD itself and is deliberately not in AAD.
 *
 * The iteration count is stored in the file so old keyfiles stay readable
 * if the default changes. Opening rejects counts above kMaxIterations, so a
 * hostile file cannot turn a decryption attempt into an unbounded CPU burn.
 */
#ifndef GEODESIC_DEM_KEYFILE_H
#define GEODESIC_DEM_KEYFILE_H

#include <cstddef>
#include <cstdint>

namespace geodesic::dem {

inline constexpr std::size_t kKeyfileMagicBytes = 11;
inline constexpr std::size_t kKeyfileHeaderBytes = 60;
inline constexpr std::size_t kKeyfileSaltBytes = 16;
inline constexpr std::size_t kKeyfileAadBytes = 44; // everything before the tag

/* Picked so one derivation costs a few hundred milliseconds on the
 * reference machine; see docs/parameters.md. */
inline constexpr uint32_t kKeyfileIterations = 100000;
inline constexpr uint32_t kKeyfileMaxIterations = 4u * 1024u * 1024u;

inline constexpr std::size_t keyfile_bound(std::size_t n) noexcept {
  return kKeyfileHeaderBytes + n;
}

/* True when buf begins with the sealed-keyfile magic. */
bool keyfile_is_sealed(const uint8_t* buf, std::size_t len) noexcept;

/* Seals inlen raw key bytes. Returns false when outcap is too small or the
 * CSPRNG fails. The caller owns the passphrase buffer. */
bool keyfile_seal(uint8_t* out, std::size_t outcap, std::size_t* outlen,
                  const uint8_t* in, std::size_t inlen, const uint8_t* pass,
                  std::size_t passlen) noexcept;

/* Opens a sealed keyfile. Returns false on a malformed header, an
 * out-of-range iteration count, a wrong passphrase or any tampering. No
 * plaintext is written unless the tag verifies. */
bool keyfile_open(uint8_t* out, std::size_t outcap, std::size_t* outlen,
                  const uint8_t* in, std::size_t inlen, const uint8_t* pass,
                  std::size_t passlen) noexcept;

} // namespace geodesic::dem

#endif // GEODESIC_DEM_KEYFILE_H