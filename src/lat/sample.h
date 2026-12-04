/* Sampling for ML-KEM: uniform rejection sampling (FIPS 203 Alg. 1) and the
 * centred binomial distribution (FIPS 203 Alg. 7), plus the PRF. */
#ifndef GEODESIC_LAT_SAMPLE_H
#define GEODESIC_LAT_SAMPLE_H

#include <cstddef>
#include <cstdint>

namespace geodesic::lat {

/* Fills r with 256 coefficients uniform on [0,q) by rejection sampling a
 * SHAKE128 stream seeded with rho||x||y, i.e. matrix entry A[y][x]. */
void sample_uniform_ntt(int16_t r[256], const uint8_t rho[32], uint8_t x,
                        uint8_t y) noexcept;

/* Centred binomial with eta = 2: coefficients in {-2,-1,0,1,2}.
 * buf must hold 128 bytes (256 coefficients, 4 bits each). */
void sample_cbd2(int16_t r[256], const uint8_t buf[128]) noexcept;

/* PRF_eta(s, b) = SHAKE256(s || b, 64*eta), written to out. */
void prf(uint8_t* out, std::size_t outlen, const uint8_t s[32],
         uint8_t b) noexcept;

} // namespace geodesic::lat

#endif // GEODESIC_LAT_SAMPLE_H
