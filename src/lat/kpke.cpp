#include "lat/kpke.h"

#include <cstring>

#include "core/ct.h"
#include "core/keccak.h"
#include "lat/compress.h"
#include "lat/ntt.h"
#include "lat/poly.h"
#include "lat/sample.h"
#include "lat/serialize.h"

namespace geodesic::lat {
namespace {

/* Upper bound on the module rank this implementation is compiled for. */
constexpr unsigned kMaxRank = 4;

/* acc <- sum_j row[j] (x) vec[j], reduced after every term so that no
 * intermediate leaves int16: a base multiplication returns a value below
 * 4q, and three reduced terms stay below 3q/2. */
void accum_basemul(int16_t acc[256], const int16_t* const* row,
                   const int16_t* const* vec, unsigned k) noexcept {
  int16_t t[256];
  for (int i = 0; i < 256; ++i) {
    acc[i] = 0;
  }
  for (unsigned j = 0; j < k; ++j) {
    poly_basemul(t, row[j], vec[j]);
    poly_reduce(t);
    poly_add(acc, acc, t);
  }
  poly_reduce(acc);
}

/* Decompress_1 applied to the 32-byte message: 1665 * bit_i. */
void message_to_poly(int16_t r[256], const uint8_t m[32]) noexcept {
  for (int i = 0; i < 256; ++i) {
    const unsigned bit = (static_cast<unsigned>(m[i >> 3]) >> (i & 7)) & 1u;
    r[i] = decompress_d(static_cast<int16_t>(bit), 1);
  }
}

void poly_to_message(uint8_t m[32], const int16_t bits[256]) noexcept {
  for (int i = 0; i < 32; ++i) {
    m[i] = 0;
  }
  for (int i = 0; i < 256; ++i) {
    m[i >> 3] = static_cast<uint8_t>(m[i >> 3] |
                                     static_cast<uint8_t>((bits[i] & 1) << (i & 7)));
  }
}

} // namespace

void kpke_keygen(const KpkeParams& p, uint8_t* ek, uint8_t* dk,
                 const uint8_t d[32]) noexcept {
  int16_t mat[kMaxRank][kMaxRank][256];
  int16_t s[kMaxRank][256];
  int16_t e[kMaxRank][256];
  int16_t shat[kMaxRank][256];
  int16_t ehat[kMaxRank][256];
  int16_t that[kMaxRank][256];

  uint8_t seed[64];
  /* FIPS 203 Alg. 13: (rho, sigma) <- G(d || k). The trailing rank byte
   * domain-separates the derivation between parameter sets. */
  uint8_t dk_seed[33];
  std::memcpy(dk_seed, d, 32);
  dk_seed[32] = static_cast<uint8_t>(p.k);
  core::sha3_512(seed, dk_seed, sizeof dk_seed);
  core::secure_zero(dk_seed, sizeof dk_seed);
  const uint8_t* rho = seed;
  const uint8_t* sigma = seed + 32;

  uint8_t buf[128];
  uint8_t nonce = 0;
  for (unsigned i = 0; i < p.k; ++i) {
    prf(buf, sizeof buf, sigma, nonce++);
    sample_cbd2(s[i], buf);
  }
  for (unsigned i = 0; i < p.k; ++i) {
    prf(buf, sizeof buf, sigma, nonce++);
    sample_cbd2(e[i], buf);
  }

  for (unsigned i = 0; i < p.k; ++i) {
    std::memcpy(shat[i], s[i], sizeof shat[i]);
    std::memcpy(ehat[i], e[i], sizeof ehat[i]);
    ntt(shat[i]);
    poly_reduce(shat[i]);
    ntt(ehat[i]);
    poly_reduce(ehat[i]);
  }

  for (unsigned i = 0; i < p.k; ++i) {
    for (unsigned j = 0; j < p.k; ++j) {
      /* A[i][j] = SampleNTT(rho || j || i) */
      sample_uniform_ntt(mat[i][j], rho, static_cast<uint8_t>(j),
                         static_cast<uint8_t>(i));
    }
  }

  const int16_t* row[kMaxRank];
  const int16_t* vec[kMaxRank];
  for (unsigned i = 0; i < p.k; ++i) {
    for (unsigned j = 0; j < p.k; ++j) {
      row[j] = mat[i][j];
      vec[j] = shat[j];
    }
    accum_basemul(that[i], row, vec, p.k);
    /* Each base multiplication contributed a factor R^-1; multiply it out
     * before storing t_hat, which is a plain NTT-domain value. */
    poly_tomont(that[i]);
    poly_reduce(that[i]);
    poly_add(that[i], that[i], ehat[i]);
    poly_reduce(that[i]);
    poly_canonicalize(that[i]);
  }

  uint8_t* pos = ek;
  for (unsigned i = 0; i < p.k; ++i) {
    poly_encode(that[i], pos, 12);
    pos += 384;
  }
  std::memcpy(pos, rho, 32);

  uint8_t* dpos = dk;
  for (unsigned i = 0; i < p.k; ++i) {
    poly_canonicalize(shat[i]);
    poly_encode(shat[i], dpos, 12);
    dpos += 384;
  }

  core::secure_zero(seed, sizeof seed);
  core::secure_zero(s, sizeof s);
  core::secure_zero(e, sizeof e);
}

void kpke_encrypt(const KpkeParams& p, uint8_t* ct, const uint8_t* ek,
                  const uint8_t m[32], const uint8_t r[32]) noexcept {
  int16_t that[kMaxRank][256];
  int16_t y[kMaxRank][256];
  int16_t e1[kMaxRank][256];
  int16_t yhat[kMaxRank][256];
  int16_t e2[256];

  for (unsigned i = 0; i < p.k; ++i) {
    poly_decode(that[i], ek + 384 * i, 12);
  }
  uint8_t rho[32];
  std::memcpy(rho, ek + 384 * p.k, 32);

  uint8_t buf[128];
  uint8_t nonce = 0;
  for (unsigned i = 0; i < p.k; ++i) {
    prf(buf, sizeof buf, r, nonce++);
    sample_cbd2(y[i], buf);
  }
  for (unsigned i = 0; i < p.k; ++i) {
    prf(buf, sizeof buf, r, nonce++);
    sample_cbd2(e1[i], buf);
  }
  prf(buf, sizeof buf, r, nonce++);
  sample_cbd2(e2, buf);

  for (unsigned i = 0; i < p.k; ++i) {
    std::memcpy(yhat[i], y[i], sizeof yhat[i]);
    ntt(yhat[i]);
    poly_reduce(yhat[i]);
  }

  const int16_t* row[kMaxRank];
  const int16_t* vec[kMaxRank];

  /* u = A^T y + e1, with (A^T)[i][j] = A[j][i] = SampleNTT(rho || i || j). */
  for (unsigned i = 0; i < p.k; ++i) {
    int16_t ati[kMaxRank][256];
    for (unsigned j = 0; j < p.k; ++j) {
      sample_uniform_ntt(ati[j], rho, static_cast<uint8_t>(i),
                         static_cast<uint8_t>(j));
    }
    for (unsigned j = 0; j < p.k; ++j) {
      row[j] = ati[j];
      vec[j] = yhat[j];
    }
    /* The accumulator must be a separate buffer: accum_basemul clears it
     * before reading row[0], so reusing ati[0] would erase a matrix row. */
    int16_t uvec[256];
    accum_basemul(uvec, row, vec, p.k);
    invntt_tomont(uvec);
    poly_reduce(uvec);
    poly_add(uvec, uvec, e1[i]);
    poly_canonicalize(uvec);
    poly_compress(uvec, uvec, p.du);
    poly_encode(uvec, ct + 32 * p.du * i, p.du);
  }

  /* v = t^T y + e2 + Decompress_1(m) */
  int16_t v[256];
  int16_t mpoly[256];
  for (unsigned j = 0; j < p.k; ++j) {
    row[j] = that[j];
    vec[j] = yhat[j];
  }
  accum_basemul(v, row, vec, p.k);
  invntt_tomont(v);
  poly_reduce(v);
  message_to_poly(mpoly, m);
  poly_add(v, v, e2);
  poly_add(v, v, mpoly);
  poly_canonicalize(v);
  poly_compress(v, v, p.dv);
  poly_encode(v, ct + 32 * p.du * p.k, p.dv);

  core::secure_zero(y, sizeof y);
}

void kpke_decrypt(const KpkeParams& p, uint8_t m[32], const uint8_t* dk,
                  const uint8_t* ct) noexcept {
  int16_t shat[kMaxRank][256];
  int16_t u[kMaxRank][256];
  int16_t uhat[kMaxRank][256];
  int16_t acc[256];
  int16_t v[256];
  int16_t t[256];

  for (unsigned i = 0; i < p.k; ++i) {
    poly_decode(shat[i], dk + 384 * i, 12);
  }
  for (unsigned i = 0; i < p.k; ++i) {
    poly_decode(t, ct + 32 * p.du * i, p.du);
    poly_decompress(u[i], t, p.du);
    std::memcpy(uhat[i], u[i], sizeof uhat[i]);
    ntt(uhat[i]);
    poly_reduce(uhat[i]);
  }
  poly_decode(t, ct + 32 * p.du * p.k, p.dv);
  poly_decompress(v, t, p.dv);

  const int16_t* row[kMaxRank];
  const int16_t* vec[kMaxRank];
  for (unsigned j = 0; j < p.k; ++j) {
    row[j] = shat[j];
    vec[j] = uhat[j];
  }
  accum_basemul(acc, row, vec, p.k);
  invntt_tomont(acc);
  poly_reduce(acc);

  /* w = v - s^T u, then compress to a single bit per coefficient. */
  poly_sub(acc, v, acc);
  poly_canonicalize(acc);
  poly_compress(acc, acc, 1);
  poly_to_message(m, acc);
}

} // namespace geodesic::lat
