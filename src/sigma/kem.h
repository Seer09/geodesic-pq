/* Sigma layer: experimental CSIDH-512 KEM used by the GEODESIC-ISO/LAB
* profile.
*
* Construction (hash-DH over the class-group action, CCA-style):
*   sk = a, packed exponent (37 bytes, canonical nibble order)
*   pk = [a] * E0                         (64 bytes, plain A in F_p, LE)
*   encaps(pk): e <- uniform box; ct = [e] * E0; Z = [e] * pk
*               ss = SHA3-256(label || 0x01 || ct || Z)
*   decaps(sk, ct): Z = [a] * ct
*                   ss = SHA3-256(label || 0x01 || ct || Z)
*
* The ciphertext is a supersingular curve and is validated before the
* action; an invalid ciphertext yields a deterministic implicit-rejection
* secret derived from the ciphertext alone, plus a false return value.
*
* WARNING: LAB profile only. The action is not constant-time in the
* exponent, digits are sampled from a uniform box rather than a proven
* near-uniform distribution on Cl(O), and the security level of
* CSIDH-512 is unverified (see docs/parameters.md and the kill criteria).
* There is no re-encryption check; CCA security rests on ciphertext
* validation plus the hashed DH transcript in the random-oracle model. */
#ifndef GEODESIC_SIGMA_KEM_H
#define GEODESIC_SIGMA_KEM_H

#include <cstddef>
#include <cstdint>

#include "sigma/action.h"
#include "sigma/fp.h"

namespace geodesic::sigma {

inline constexpr std::size_t kSkBytes = kNumPrimes / 2;
inline constexpr std::size_t kPkBytes = kFpBytes;
inline constexpr std::size_t kCtBytes = kFpBytes;
inline constexpr std::size_t kSsBytes = 32;

static_assert(kSkBytes == 37);
static_assert(kPkBytes == 64);

/* Domain-separation label; also part of the published transcript. */
inline constexpr char kLabel[] =
    "GEODESIC-PQ sigma KEM v1 (CSIDH-512 LAB)";

/* pk must not be checked by callers for speed; see check_public. */
bool check_public(const uint8_t pk[kPkBytes]) noexcept;

/* Returns false if the platform CSPRNG failed. */
bool keypair(uint8_t pk[kPkBytes], uint8_t sk[kSkBytes]) noexcept;
bool keypair_derand(uint8_t pk[kPkBytes], uint8_t sk[kSkBytes],
                    const uint8_t seed[32]) noexcept;

/* pk = [decode(sk)] * E0. Returns false if sk encodes an out-of-range
* exponent digit. */
bool derive_public(uint8_t pk[kPkBytes], const uint8_t sk[kSkBytes]) noexcept;

/* Returns false if pk is not a valid public curve or the RNG fails; ct
* and ss are left untouched in that case. */
bool encaps(uint8_t ct[kCtBytes], uint8_t ss[kSsBytes],
            const uint8_t pk[kPkBytes]) noexcept;
bool encaps_derand(uint8_t ct[kCtBytes], uint8_t ss[kSsBytes],
                   const uint8_t pk[kPkBytes], const uint8_t seed[32]) noexcept;

/* Always writes a 32-byte secret. Returns false for an invalid ciphertext
* or secret key, in which case ss is the implicit-rejection value. */
bool decaps(uint8_t ss[kSsBytes], const uint8_t sk[kSkBytes],
            const uint8_t ct[kCtBytes]) noexcept;

} // namespace geodesic::sigma

#endif // GEODESIC_SIGMA_KEM_H
