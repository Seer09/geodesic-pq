/* Compress_d and Decompress_d (FIPS 203 section 4.2.1).
 *
 * Compress_d maps Z_q onto {0,...,2^d-1} by rounding 2^d*x/q to the nearest
 * integer; Decompress_d inverts it up to the rounding error of at most
 * q/2^(d+1). Inputs to compress_d must be canonical, i.e. in [0, q). */
#ifndef GEODESIC_LAT_COMPRESS_H
#define GEODESIC_LAT_COMPRESS_H

#include <cstdint>

namespace geodesic::lat {

int16_t compress_d(int16_t x, unsigned d) noexcept;
int16_t decompress_d(int16_t y, unsigned d) noexcept;

void poly_compress(int16_t r[256], const int16_t a[256], unsigned d) noexcept;
void poly_decompress(int16_t r[256], const int16_t a[256],
                     unsigned d) noexcept;

} // namespace geodesic::lat

#endif // GEODESIC_LAT_COMPRESS_H
