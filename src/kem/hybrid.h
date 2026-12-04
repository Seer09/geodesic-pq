/* GEODESIC-L3 hybrid KEM: ML-KEM-768 (Lambda, Module-LWE) combined with
 * X25519 (classical ECDH). The pair is combined with a dual-PRF style
 * extract-then-expand that binds both ciphertexts and both public keys into
 * the transcript, so a break of either component alone does not recover the
 * session key. This is the default profile. */
#ifndef GEODESIC_KEM_HYBRID_H
#define GEODESIC_KEM_HYBRID_H

#include <cstddef>
#include <cstdint>

#include "ecc/curve25519.h"
#include "kem/mlkem.h"

namespace geodesic::kem {

/* pk = ek_L (1184) || pk_X (32);
 * sk = dk_L (2400) || xseed (32) || pk_X (32);
 * ct = ct_L (1088) || epk_X (32). */
inline constexpr std::size_t HYBRID_PK_BYTES =
    MLKEM768_EK_BYTES + ecc::X25519_BYTES;
inline constexpr std::size_t HYBRID_SK_BYTES =
    MLKEM768_DK_BYTES + ecc::X25519_BYTES + ecc::X25519_BYTES;
inline constexpr std::size_t HYBRID_CT_BYTES =
    MLKEM768_CT_BYTES + ecc::X25519_BYTES;
inline constexpr std::size_t HYBRID_SS_BYTES = 32;

static_assert(HYBRID_PK_BYTES == 1216);
static_assert(HYBRID_SK_BYTES == 2464);
static_assert(HYBRID_CT_BYTES == 1120);

/* Combiner domain separation; also part of the published transcript. */
inline constexpr char kHybridLabel[] =
    "GEODESIC-PQ hybrid KEM v1 (ML-KEM-768 + X25519)";

/* ss = HKDF-SHA3-256(salt = zeros, ikm = ss_l || ss_x,
 * info = kHybridLabel || ct || pk, L = 32), i.e. the first block of
 * HKDF-Expand. Exposed so interoperability tests can recompute it and so
 * the construction stays auditable in one place. */
void hybrid_combine(uint8_t ss[HYBRID_SS_BYTES], const uint8_t ss_l[32],
                    const uint8_t ss_x[32], const uint8_t* ct,
                    const uint8_t* pk) noexcept;

/* Returns false if the platform CSPRNG failed. */
bool hybrid_keypair(uint8_t* pk, uint8_t* sk) noexcept;
bool hybrid_keypair_derand(uint8_t* pk, uint8_t* sk, const uint8_t d[32],
                           const uint8_t z[32],
                           const uint8_t xseed[32]) noexcept;

/* Returns false if the encapsulation key is invalid (ML-KEM modulus check
 * failure or a low-order X25519 public key that yields a zero secret); ct
 * and ss are left untouched in that case. */
bool hybrid_encaps(uint8_t* ct, uint8_t* ss, const uint8_t* pk) noexcept;
bool hybrid_encaps_derand(uint8_t* ct, uint8_t* ss, const uint8_t* pk,
                          const uint8_t m[32],
                          const uint8_t eseed[32]) noexcept;

/* Always produces a 32-byte shared secret for structurally valid inputs:
 * the ML-KEM layer performs implicit rejection and the X25519 layer is
 * checked for the zero result. Returns false when ct encodes a low-order
 * X25519 point (the one ciphertext check the combiner cannot absorb). */
bool hybrid_decaps(uint8_t* ss, const uint8_t* ct, const uint8_t* sk) noexcept;

} // namespace geodesic::kem

#endif // GEODESIC_KEM_HYBRID_H
