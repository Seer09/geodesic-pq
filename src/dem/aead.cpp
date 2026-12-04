#include "dem/aead.h"

#include <cstring>

#include "core/ct.h"
#include "dem/chacha20.h"
#include "dem/poly1305.h"

namespace geodesic::dem {
namespace {

void mac_padded(Poly1305& mac, const uint8_t* data, std::size_t len) noexcept {
  mac.update(data, len);
  const std::size_t rem = len % 16;
  if (rem != 0) {
    const uint8_t zeros[16] = {0};
    mac.update(zeros, 16 - rem);
  }
}

void compute_tag(uint8_t tag[kTagLen], const uint8_t key[kKeyLen],
                 const uint8_t nonce[kNonceLen], const uint8_t* aad,
                 std::size_t aadlen, const uint8_t* ct,
                 std::size_t ctlen) noexcept {
  /* Block 0 of the ChaCha20 keystream is the Poly1305 one-time key. */
  uint8_t block0[64];
  const uint8_t zeros32[32] = {0};
  chacha20_xor(block0, zeros32, sizeof block0, key, 0, nonce);

  Poly1305 mac;
  mac.init(block0);
  mac_padded(mac, aad, aadlen);
  mac_padded(mac, ct, ctlen);

  uint8_t lengths[16];
  core::store64_le(lengths + 0, static_cast<uint64_t>(aadlen));
  core::store64_le(lengths + 8, static_cast<uint64_t>(ctlen));
  mac.update(lengths, sizeof lengths);
  mac.finish(tag);

  core::secure_zero(block0, sizeof block0);
}

}  // namespace

void aead_seal(uint8_t* ct, uint8_t tag[kTagLen], const uint8_t key[kKeyLen],
               const uint8_t nonce[kNonceLen], const uint8_t* aad,
               std::size_t aadlen, const uint8_t* pt,
               std::size_t ptlen) noexcept {
  chacha20_xor(ct, pt, ptlen, key, 1, nonce);
  compute_tag(tag, key, nonce, aad, aadlen, ct, ptlen);
}

bool aead_open(uint8_t* pt, const uint8_t key[kKeyLen],
               const uint8_t nonce[kNonceLen], const uint8_t* aad,
               std::size_t aadlen, const uint8_t* ct, std::size_t ctlen,
               const uint8_t tag[kTagLen]) noexcept {
  uint8_t expect[kTagLen];
  compute_tag(expect, key, nonce, aad, aadlen, ct, ctlen);
  const bool ok = core::ct_memcmp(expect, tag, kTagLen) == 1;
  core::secure_zero(expect, sizeof expect);
  if (!ok) {
    return false;
  }
  chacha20_xor(pt, ct, ctlen, key, 1, nonce);
  return true;
}

}  // namespace geodesic::dem
