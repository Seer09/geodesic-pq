#include "kem/hybrid.h"

#include <cstring>

#include "core/ct.h"
#include "core/hkdf.h"
#include "core/random.h"

namespace geodesic::kem {
namespace {

constexpr std::size_t kEk = MLKEM768_EK_BYTES;
constexpr std::size_t kDk = MLKEM768_DK_BYTES;
constexpr std::size_t kCt = MLKEM768_CT_BYTES;
constexpr std::size_t kX = ecc::X25519_BYTES;
constexpr std::size_t kSkX = kDk;
constexpr std::size_t kSkPk = kDk + kX;
constexpr std::size_t kEkInDk = 1152; /* dk = dkPKE || ek || H(ek) || z */

bool all_zero(const uint8_t* p, std::size_t n) noexcept {
  uint8_t acc = 0;
  for (std::size_t i = 0; i < n; ++i) {
    acc |= p[i];
  }
  return acc == 0;
}

} // namespace

void hybrid_combine(uint8_t ss[HYBRID_SS_BYTES], const uint8_t ss_l[32],
                    const uint8_t ss_x[32], const uint8_t* ct,
                    const uint8_t* pk) noexcept {
  /* Dual-PRF combiner: PRK = HKDF-Extract(zeros, ss_L || ss_X), then the
   * first SHA3-256 block of HKDF-Expand over the transcript-binding label,
   * both ciphertexts and both public keys. A 32-byte output is one block,
   * so Expand collapses to a single HMAC call. */
  uint8_t ikm[64];
  std::memcpy(ikm, ss_l, 32);
  std::memcpy(ikm + 32, ss_x, 32);
  uint8_t prk[32];
  core::hkdf_extract(prk, nullptr, 0, ikm, sizeof ikm);
  const uint8_t counter = 1;
  core::HmacSha3_256 h;
  h.init(prk, sizeof prk);
  h.update(reinterpret_cast<const uint8_t*>(kHybridLabel),
           sizeof(kHybridLabel) - 1);
  h.update(ct, HYBRID_CT_BYTES);
  h.update(pk, HYBRID_PK_BYTES);
  h.update(&counter, 1);
  h.finish(ss);
  core::secure_zero(ikm, sizeof ikm);
  core::secure_zero(prk, sizeof prk);
}

bool hybrid_keypair(uint8_t* pk, uint8_t* sk) noexcept {
  uint8_t d[32], z[32], xseed[32];
  if (!core::random_bytes(d, sizeof d) || !core::random_bytes(z, sizeof z) ||
      !core::random_bytes(xseed, sizeof xseed)) {
    return false;
  }
  const bool ok = hybrid_keypair_derand(pk, sk, d, z, xseed);
  core::secure_zero(d, sizeof d);
  core::secure_zero(z, sizeof z);
  core::secure_zero(xseed, sizeof xseed);
  return ok;
}

bool hybrid_keypair_derand(uint8_t* pk, uint8_t* sk, const uint8_t d[32],
                           const uint8_t z[32],
                           const uint8_t xseed[32]) noexcept {
  if (!mlkem768_keypair_derand(pk, sk, d, z)) {
    return false;
  }
  uint8_t pk_x[kX];
  ecc::x25519_base(pk_x, xseed);
  std::memcpy(sk + kSkX, xseed, kX);
  std::memcpy(sk + kSkPk, pk_x, kX);
  std::memcpy(pk + kEk, pk_x, kX);
  return true;
}

bool hybrid_encaps(uint8_t* ct, uint8_t* ss, const uint8_t* pk) noexcept {
  uint8_t m[32], eseed[32];
  if (!core::random_bytes(m, sizeof m) ||
      !core::random_bytes(eseed, sizeof eseed)) {
    return false;
  }
  const bool ok = hybrid_encaps_derand(ct, ss, pk, m, eseed);
  core::secure_zero(m, sizeof m);
  core::secure_zero(eseed, sizeof eseed);
  return ok;
}

bool hybrid_encaps_derand(uint8_t* ct, uint8_t* ss, const uint8_t* pk,
                          const uint8_t m[32],
                          const uint8_t eseed[32]) noexcept {
  if (!mlkem768_ek_valid(pk)) {
    return false;
  }
  uint8_t ss_l[32];
  if (!mlkem768_encaps_derand(ct, ss_l, pk, m)) {
    return false;
  }
  uint8_t* ct_x = ct + kCt;
  ecc::x25519_base(ct_x, eseed);
  uint8_t ss_x[32];
  ecc::x25519(ss_x, eseed, pk + kEk);
  if (all_zero(ss_x, 32)) {
    core::secure_zero(ss_l, sizeof ss_l);
    return false;
  }
  hybrid_combine(ss, ss_l, ss_x, ct, pk);
  core::secure_zero(ss_l, sizeof ss_l);
  core::secure_zero(ss_x, sizeof ss_x);
  return true;
}

bool hybrid_decaps(uint8_t* ss, const uint8_t* ct, const uint8_t* sk) noexcept {
  uint8_t ss_l[32];
  mlkem768_decaps(ss_l, ct, sk);
  uint8_t ss_x[32];
  ecc::x25519(ss_x, sk + kSkX, ct + kCt);
  if (all_zero(ss_x, 32)) {
    core::secure_zero(ss_l, sizeof ss_l);
    return false;
  }
  /* Rebuild pk = ek_L || pk_X; ek_L is embedded in dk (FIPS 203 layout). */
  uint8_t pk[HYBRID_PK_BYTES];
  std::memcpy(pk, sk + kEkInDk, kEk);
  std::memcpy(pk + kEk, sk + kSkPk, kX);
  hybrid_combine(ss, ss_l, ss_x, ct, pk);
  core::secure_zero(ss_l, sizeof ss_l);
  core::secure_zero(ss_x, sizeof ss_x);
  core::secure_zero(pk, sizeof pk);
  return true;
}

} // namespace geodesic::kem
