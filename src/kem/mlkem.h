/* ML-KEM-768 (FIPS 203) with the FO^perp transform and implicit rejection.
 *
 * The de-randomised entry points take the seeds explicitly; they exist for
 * KAT generation and testing and must not be used to key a real session.
 *
 * Threat model: IND-CCA2 under Module-LWE for the K-PKE layer plus the
 * standard random-oracle assumptions on G, H and J (FIPS 203 section 8). */
#ifndef GEODESIC_KEM_MLKEM_H
#define GEODESIC_KEM_MLKEM_H

#include <cstddef>
#include <cstdint>

namespace geodesic::kem {

inline constexpr std::size_t MLKEM768_EK_BYTES = 1184;
inline constexpr std::size_t MLKEM768_DK_BYTES = 2400;
inline constexpr std::size_t MLKEM768_CT_BYTES = 1088;
inline constexpr std::size_t MLKEM768_SS_BYTES = 32;

/* Returns false only if the platform CSPRNG failed. */
bool mlkem768_keypair(uint8_t* ek, uint8_t* dk) noexcept;
bool mlkem768_keypair_derand(uint8_t* ek, uint8_t* dk, const uint8_t d[32],
                             const uint8_t z[32]) noexcept;

/* Returns false if the encapsulation key fails the FIPS 203 section 7.2
 * modulus check; in that case ct and ss are left untouched. */
bool mlkem768_encaps(uint8_t* ct, uint8_t* ss, const uint8_t* ek) noexcept;
bool mlkem768_encaps_derand(uint8_t* ct, uint8_t* ss, const uint8_t* ek,
                            const uint8_t m[32]) noexcept;

/* Always produces a 32-byte shared secret: a ciphertext that fails to
 * re-encrypt yields J(z || ct) rather than an error (implicit rejection).
 * Returns 0; the return value exists so callers can grow the contract. */
int mlkem768_decaps(uint8_t* ss, const uint8_t* ct, const uint8_t* dk) noexcept;

/* FIPS 203 section 7.2 modulus check on an encapsulation key. */
bool mlkem768_ek_valid(const uint8_t* ek) noexcept;

} // namespace geodesic::kem

#endif // GEODESIC_KEM_MLKEM_H
