#include "dem/container.h"

#include <cstring>

#include "core/ct.h"
#include "core/hkdf.h"
#include "core/random.h"
#include "dem/aead.h"

namespace geodesic::dem {
namespace {

constexpr uint8_t kMagic[8] = {0x47, 0x45, 0x4f, 0x44, 0x45, 0x53, 0x49, 0x43};
constexpr uint8_t kVersion = 1;
constexpr uint8_t kProfile = 1;
constexpr char kKeyLabel[] = "GEODESIC-PQ DEM v1 key";
constexpr std::size_t kKemCtOff = 12;
constexpr std::size_t kSaltOff = kKemCtOff + kem::HYBRID_CT_BYTES;
constexpr std::size_t kAadBytes = kHeaderBytes + 8 + 1;

void write_header(uint8_t* hdr, const uint8_t* kem_ct,
                  const uint8_t* salt) noexcept {
  std::memcpy(hdr, kMagic, sizeof kMagic);
  hdr[8] = kVersion;
  hdr[9] = kProfile;
  hdr[10] = 0; /* reserved */
  hdr[11] = 0;
  std::memcpy(hdr + kKemCtOff, kem_ct, kem::HYBRID_CT_BYTES);
  std::memcpy(hdr + kSaltOff, salt, kSaltBytes);
}

/* Salt + session secret -> per-file DEM key (single-block HKDF-Expand). */
void derive_key(uint8_t key[32], const uint8_t ss[32],
                const uint8_t salt[kSaltBytes]) noexcept {
  uint8_t prk[core::kHashBytes];
  core::hkdf_extract(prk, salt, kSaltBytes, ss, 32);
  core::hkdf_expand(key, 32, prk,
                    reinterpret_cast<const uint8_t*>(kKeyLabel),
                    sizeof kKeyLabel - 1);
  core::secure_zero(prk, sizeof prk);
}

void chunk_nonce(uint8_t nonce[kNonceLen], std::size_t index) noexcept {
  std::memset(nonce, 0, 4);
  core::store64_le(nonce + 4, static_cast<uint64_t>(index));
}

void chunk_aad(uint8_t aad[kAadBytes], const uint8_t* hdr, std::size_t index,
               bool final) noexcept {
  std::memcpy(aad, hdr, kHeaderBytes);
  core::store64_le(aad + kHeaderBytes, static_cast<uint64_t>(index));
  aad[kHeaderBytes + 8] = final ? 1u : 0u;
}

void seal_chunk(uint8_t* dst, const uint8_t* src, std::size_t len,
                std::size_t index, const uint8_t key[32],
                const uint8_t* hdr, bool final) noexcept {
  uint8_t aad[kAadBytes];
  chunk_aad(aad, hdr, index, final);
  uint8_t nonce[kNonceLen];
  chunk_nonce(nonce, index);
  aead_seal(dst, dst + len, key, nonce, aad, sizeof aad, src, len);
  core::secure_zero(aad, sizeof aad);
}

bool open_chunk(uint8_t* dst, const uint8_t* src, std::size_t len,
                std::size_t index, const uint8_t key[32], const uint8_t* hdr,
                bool final) noexcept {
  uint8_t aad[kAadBytes];
  chunk_aad(aad, hdr, index, final);
  uint8_t nonce[kNonceLen];
  chunk_nonce(nonce, index);
  const bool ok =
      aead_open(dst, key, nonce, aad, sizeof aad, src, len, src + len);
  core::secure_zero(aad, sizeof aad);
  return ok;
}

} // namespace

size_t container_bound(std::size_t inlen) noexcept {
  const std::size_t chunks = inlen / kChunkBytes + 1;
  if (chunks > (SIZE_MAX - kHeaderBytes - inlen) / kTagBytes) {
    return SIZE_MAX; /* signals "too large to represent" */
  }
  return kHeaderBytes + inlen + chunks * kTagBytes;
}

bool container_seal_framed(uint8_t* out, std::size_t outcap,
                           std::size_t* outlen, const uint8_t* in,
                           std::size_t inlen,
                           const uint8_t kem_ct[kem::HYBRID_CT_BYTES],
                           const uint8_t salt[kSaltBytes],
                           const uint8_t ss[32]) noexcept {
  if (outlen == nullptr || kem_ct == nullptr || salt == nullptr ||
      ss == nullptr || out == nullptr || (in == nullptr && inlen != 0)) {
    return false;
  }
  const std::size_t need = container_bound(inlen);
  if (need == SIZE_MAX || outcap < need) {
    return false;
  }
  uint8_t hdr[kHeaderBytes];
  write_header(hdr, kem_ct, salt);
  uint8_t key[32];
  derive_key(key, ss, salt);
  std::memcpy(out, hdr, kHeaderBytes);
  std::size_t pos = 0;
  std::size_t idx = 0;
  std::size_t opos = kHeaderBytes;
  while (inlen - pos > kChunkBytes) {
    seal_chunk(out + opos, in + pos, kChunkBytes, idx, key, hdr, false);
    pos += kChunkBytes;
    opos += kChunkBytes + kTagBytes;
    ++idx;
  }
  if (inlen - pos == kChunkBytes) {
    seal_chunk(out + opos, in + pos, kChunkBytes, idx, key, hdr, false);
    pos += kChunkBytes;
    opos += kChunkBytes + kTagBytes;
    ++idx;
  }
  const std::size_t tail = inlen - pos; /* strictly below kChunkBytes */
  seal_chunk(out + opos, tail == 0 ? nullptr : in + pos, tail, idx, key, hdr,
             true);
  opos += tail + kTagBytes;
  core::secure_zero(key, sizeof key);
  *outlen = opos;
  return true;
}

bool container_open_framed(uint8_t* out, std::size_t outcap,
                           std::size_t* outlen, const uint8_t* in,
                           std::size_t inlen, const uint8_t ss[32]) noexcept {
  if (outlen == nullptr || in == nullptr || ss == nullptr) {
    return false;
  }
  if (inlen < kHeaderBytes + kTagBytes) {
    return false;
  }
  const uint8_t* hdr = in;
  if (std::memcmp(hdr, kMagic, sizeof kMagic) != 0 || hdr[8] != kVersion ||
      hdr[9] != kProfile || hdr[10] != 0 || hdr[11] != 0) {
    return false;
  }
  uint8_t key[32];
  derive_key(key, ss, hdr + kSaltOff);
  std::size_t pos = kHeaderBytes;
  std::size_t idx = 0;
  std::size_t opos = 0;
  bool final = false;
  bool ok = true;
  while (ok && !final) {
    const std::size_t avail = inlen - pos;
    final = avail < kChunkBytes + kTagBytes;
    if (final && avail < kTagBytes) {
      ok = false;
      break;
    }
    const std::size_t ctlen = final ? avail - kTagBytes : kChunkBytes;
    if (ctlen > outcap - opos) {
      ok = false;
      break;
    }
    uint8_t* dst = ctlen == 0 ? nullptr : out + opos;
    ok = open_chunk(dst, in + pos, ctlen, idx, key, hdr, final);
    opos += ctlen;
    pos += ctlen + kTagBytes;
    ++idx;
  }
  if (ok && pos != inlen) {
    ok = false;
  }
  core::secure_zero(key, sizeof key);
  if (!ok) {
    return false;
  }
  *outlen = opos;
  return true;
}

bool container_seal(uint8_t* out, std::size_t outcap, std::size_t* outlen,
                    const uint8_t* in, std::size_t inlen,
                    const uint8_t* pk) noexcept {
  uint8_t kem_ct[kem::HYBRID_CT_BYTES];
  uint8_t ss[32];
  if (!kem::hybrid_encaps(kem_ct, ss, pk)) {
    return false;
  }
  uint8_t salt[kSaltBytes];
  if (!core::random_bytes(salt, sizeof salt)) {
    core::secure_zero(ss, sizeof ss);
    return false;
  }
  const bool ok =
      container_seal_framed(out, outcap, outlen, in, inlen, kem_ct, salt, ss);
  core::secure_zero(ss, sizeof ss);
  return ok;
}

bool container_open(uint8_t* out, std::size_t outcap, std::size_t* outlen,
                    const uint8_t* in, std::size_t inlen,
                    const uint8_t* sk) noexcept {
  if (in == nullptr || inlen < kHeaderBytes) {
    return false;
  }
  uint8_t ss[32];
  if (!kem::hybrid_decaps(ss, in + kKemCtOff, sk)) {
    return false;
  }
  const bool ok = container_open_framed(out, outcap, outlen, in, inlen, ss);
  core::secure_zero(ss, sizeof ss);
  return ok;
}

} // namespace geodesic::dem
