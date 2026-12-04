/* Polynomial helpers over Z_q[X]/(X^256 + 1). */
#ifndef GEODESIC_LAT_POLY_H
#define GEODESIC_LAT_POLY_H

#include <cstdint>

namespace geodesic::lat {

/* Maps any int16 coefficient to the canonical representative in [0, q). */
int16_t poly_canonical(int16_t v) noexcept;

void poly_canonicalize(int16_t a[256]) noexcept;

/* Reduces every coefficient to the centred range (-q/2, q/2]. This is the
 * form the inverse NTT and the base multiplication expect. */
void poly_reduce(int16_t a[256]) noexcept;

/* Multiplies every coefficient by R = 2^16 mod q, i.e. moves an element
 * into Montgomery form. Needed exactly once: the public key t_hat is a sum
 * of base multiplications (each carrying a factor R^-1) that is stored
 * without a following inverse NTT to cancel it (FIPS 203 K-PKE.KeyGen). */
void poly_tomont(int16_t a[256]) noexcept;

/* Reference negacyclic schoolbook multiplication, used as the test oracle. */
void poly_mul_schoolbook(int16_t r[256], const int16_t a[256],
                         const int16_t b[256]) noexcept;

void poly_add(int16_t r[256], const int16_t a[256],
              const int16_t b[256]) noexcept;

void poly_sub(int16_t r[256], const int16_t a[256],
              const int16_t b[256]) noexcept;

}  // namespace geodesic::lat

#endif  // GEODESIC_LAT_POLY_H
