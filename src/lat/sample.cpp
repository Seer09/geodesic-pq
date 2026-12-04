#include "lat/sample.h"

#include "core/keccak.h"
#include "lat/reduce.h"

namespace geodesic::lat {

void prf(uint8_t* out, std::size_t outlen, const uint8_t s[32],
         uint8_t b) noexcept {
  uint8_t in[33];
  for (int i = 0; i < 32; ++i) {
    in[i] = s[i];
  }
  in[32] = b;
  core::shake256(out, outlen, in, sizeof in);
}

void sample_uniform_ntt(int16_t r[256], const uint8_t rho[32], uint8_t x,
                        uint8_t y) noexcept {
  uint8_t seed[34];
  for (int i = 0; i < 32; ++i) {
    seed[i] = rho[i];
  }
  seed[32] = x;
  seed[33] = y;

  core::Sponge sp;
  sp.init(168, 0x1F);
  sp.absorb(seed, sizeof seed);
  sp.finalize();

  unsigned j = 0;
  while (j < 256) {
    uint8_t c[3];
    sp.squeeze(c, sizeof c);
    /* FIPS 203 Alg. 1: two 12-bit candidates per three bytes. */
    const uint32_t d1 = static_cast<uint32_t>(c[0]) |
                        ((static_cast<uint32_t>(c[1]) & 0x0Fu) << 8);
    const uint32_t d2 = (static_cast<uint32_t>(c[1]) >> 4) |
                        (static_cast<uint32_t>(c[2]) << 4);
    if (d1 < static_cast<uint32_t>(KYBER_Q)) {
      r[j] = static_cast<int16_t>(d1);
      ++j;
    }
    if (j < 256 && d2 < static_cast<uint32_t>(KYBER_Q)) {
      r[j] = static_cast<int16_t>(d2);
      ++j;
    }
  }
}

void sample_cbd2(int16_t r[256], const uint8_t buf[128]) noexcept {
  /* FIPS 203 Alg. 7 with eta = 2: each coefficient is the difference of the
   * Hamming weights of two adjacent bit pairs, so it lies in {-2,...,2}. */
  for (int i = 0; i < 128; ++i) {
    const uint32_t b = buf[i];
    const int32_t n0 = static_cast<int32_t>(b & 1u) +
                       static_cast<int32_t>((b >> 1) & 1u);
    const int32_t n1 = static_cast<int32_t>((b >> 2) & 1u) +
                       static_cast<int32_t>((b >> 3) & 1u);
    const int32_t n2 = static_cast<int32_t>((b >> 4) & 1u) +
                       static_cast<int32_t>((b >> 5) & 1u);
    const int32_t n3 = static_cast<int32_t>((b >> 6) & 1u) +
                       static_cast<int32_t>((b >> 7) & 1u);
    r[2 * i] = static_cast<int16_t>(n0 - n1);
    r[2 * i + 1] = static_cast<int16_t>(n2 - n3);
  }
}

} // namespace geodesic::lat
