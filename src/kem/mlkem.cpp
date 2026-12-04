#include "kem/mlkem.h"

#include <cstring>

#include "core/ct.h"
#include "core/keccak.h"
#include "core/random.h"
#include "lat/kpke.h"
#include "lat/reduce.h"
#include "lat/serialize.h"

namespace geodesic::kem {
namespace {

constexpr std::size_t kEk = MLKEM768_EK_BYTES;
constexpr std::size_t kDk = MLKEM768_DK_BYTES;
constexpr std::size_t kCt = MLKEM768_CT_BYTES;
constexpr std::size_t kSs = MLKEM768_SS_BYTES;

/* Layout of dk (FIPS 203 Alg. 16): dkPKE || ek || H(ek) || z. */
constexpr std::size_t kDkPke = lat::kpke_dk_bytes(lat::MLKEM768); /* 1152 */
constexpr std::size_t kHOffset = kDkPke + kEk;                   /* 2336 */
constexpr std::size_t kZOffset = kHOffset + 32;                  /* 2368 */

static_assert(kDkPke == 1152, "unexpected dkPKE size");
static_assert(kZOffset + 32 == kDk, "dk layout does not fill 2400 bytes");
static_assert(lat::kpke_ct_bytes(lat::MLKEM768) == kCt, "ct size");

} // namespace

bool mlkem768_ek_valid(const uint8_t* ek) noexcept {
  int16_t t[256];
  for (unsigned i = 0; i < 3; ++i) {
    lat::poly_decode(t, ek + 384 * i, 12);
    for (int j = 0; j < 256; ++j) {
      if (t[j] >= lat::KYBER_Q) {
        return false;
      }
    }
  }
  return true;
}

bool mlkem768_keypair_derand(uint8_t* ek, uint8_t* dk, const uint8_t d[32],
                             const uint8_t z[32]) noexcept {
  uint8_t* dkPke = dk;
  lat::kpke_keygen(lat::MLKEM768, ek, dkPke, d);
  std::memcpy(dk + kDkPke, ek, kEk);
  core::sha3_256(dk + kHOffset, ek, kEk);
  std::memcpy(dk + kZOffset, z, 32);
  return true;
}

bool mlkem768_keypair(uint8_t* ek, uint8_t* dk) noexcept {
  uint8_t seeds[64];
  if (!core::random_bytes(seeds, sizeof seeds)) {
    return false;
  }
  const bool ok = mlkem768_keypair_derand(ek, dk, seeds, seeds + 32);
  core::secure_zero(seeds, sizeof seeds);
  return ok;
}

bool mlkem768_encaps_derand(uint8_t* ct, uint8_t* ss, const uint8_t* ek,
                            const uint8_t m[32]) noexcept {
  if (!mlkem768_ek_valid(ek)) {
    return false;
  }
  /* (K, r) <- G(m || H(ek)) */
  uint8_t h[32];
  core::sha3_256(h, ek, kEk);
  uint8_t buf[64];
  std::memcpy(buf, m, 32);
  std::memcpy(buf + 32, h, 32);
  uint8_t g[64];
  core::sha3_512(g, buf, sizeof buf);

  std::memcpy(ss, g, kSs);
  lat::kpke_encrypt(lat::MLKEM768, ct, ek, m, g + 32);

  core::secure_zero(buf, sizeof buf);
  core::secure_zero(g, sizeof g);
  return true;
}

bool mlkem768_encaps(uint8_t* ct, uint8_t* ss, const uint8_t* ek) noexcept {
  uint8_t m[32];
  if (!core::random_bytes(m, sizeof m)) {
    return false;
  }
  const bool ok = mlkem768_encaps_derand(ct, ss, ek, m);
  core::secure_zero(m, sizeof m);
  return ok;
}

int mlkem768_decaps(uint8_t* ss, const uint8_t* ct,
                    const uint8_t* dk) noexcept {
  const uint8_t* ek = dk + kDkPke;
  const uint8_t* h = dk + kHOffset;
  const uint8_t* z = dk + kZOffset;

  uint8_t m[32];
  lat::kpke_decrypt(lat::MLKEM768, m, dk, ct);

  /* Re-derive (K, r) from the decrypted message and re-encrypt. */
  uint8_t buf[64];
  std::memcpy(buf, m, 32);
  std::memcpy(buf + 32, h, 32);
  uint8_t g[64];
  core::sha3_512(g, buf, sizeof buf);

  uint8_t ct2[kCt];
  lat::kpke_encrypt(lat::MLKEM768, ct2, ek, m, g + 32);

  /* Implicit rejection: K_bar <- J(z || ct) on any mismatch. */
  uint8_t jbuf[32 + kCt];
  std::memcpy(jbuf, z, 32);
  std::memcpy(jbuf + 32, ct, kCt);
  uint8_t kbar[kSs];
  core::shake256(kbar, sizeof kbar, jbuf, sizeof jbuf);

  const int ok = core::ct_memcmp(ct, ct2, kCt);
  const uint8_t mask = static_cast<uint8_t>(0u - static_cast<unsigned>(ok));
  for (std::size_t i = 0; i < kSs; ++i) {
    ss[i] = static_cast<uint8_t>((g[i] & mask) |
                                 (kbar[i] & static_cast<uint8_t>(~mask)));
  }

  core::secure_zero(m, sizeof m);
  core::secure_zero(buf, sizeof buf);
  core::secure_zero(g, sizeof g);
  core::secure_zero(jbuf, sizeof jbuf);
  return 0;
}

} // namespace geodesic::kem
