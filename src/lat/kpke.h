/* K-PKE, the IND-CPA public-key encryption scheme underneath ML-KEM
 * (FIPS 203 section 5). This layer is deliberately not secure on its own:
 * it is deterministic given (m, r) and leaks plaintext equality. The FO
 * transform in kem/mlkem.cpp is what makes it IND-CCA2. */
#ifndef GEODESIC_LAT_KPKE_H
#define GEODESIC_LAT_KPKE_H

#include <cstddef>
#include <cstdint>

namespace geodesic::lat {

struct KpkeParams {
  unsigned k;    /* module rank */
  unsigned eta1; /* CBD parameter for the secret and the ephemeral */
  unsigned eta2; /* CBD parameter for e1 and e2 */
  unsigned du;   /* compression bits for u */
  unsigned dv;   /* compression bits for v */
};

inline constexpr KpkeParams MLKEM768 = {3, 2, 2, 10, 4};

constexpr std::size_t kpke_ek_bytes(const KpkeParams& p) noexcept {
  return static_cast<std::size_t>(384u * p.k + 32u);
}
constexpr std::size_t kpke_dk_bytes(const KpkeParams& p) noexcept {
  return static_cast<std::size_t>(384u * p.k);
}
constexpr std::size_t kpke_ct_bytes(const KpkeParams& p) noexcept {
  return static_cast<std::size_t>(32u * p.du * p.k + 32u * p.dv);
}

/* (ek, dk) <- K-PKE.KeyGen(d). ek is kpke_ek_bytes(p), dk is kpke_dk_bytes(p). */
void kpke_keygen(const KpkeParams& p, uint8_t* ek, uint8_t* dk,
                 const uint8_t d[32]) noexcept;

/* ct <- K-PKE.Encrypt(ek, m, r). */
void kpke_encrypt(const KpkeParams& p, uint8_t* ct, const uint8_t* ek,
                  const uint8_t m[32], const uint8_t r[32]) noexcept;

/* m <- K-PKE.Decrypt(dk, ct). */
void kpke_decrypt(const KpkeParams& p, uint8_t m[32], const uint8_t* dk,
                  const uint8_t* ct) noexcept;

} // namespace geodesic::lat

#endif // GEODESIC_LAT_KPKE_H
