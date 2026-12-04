#include "core/hkdf.h"

#include <cstring>

#include "core/ct.h"

namespace geodesic::core {
namespace {

constexpr uint8_t kPadIp = 0x36;
constexpr uint8_t kPadOp = 0x5c;
constexpr uint8_t kDs = 0x06; /* SHA3 domain separation suffix */

} // namespace

void HmacSha3_256::init(const uint8_t* key, std::size_t keylen) noexcept {
  /* Normalise the key to one block: hash it when it is longer than the
   * block, zero-pad it otherwise (RFC 2104). */
  uint8_t normalised[kHmacBlockBytes] = {};
  if (keylen > kHmacBlockBytes) {
    sha3_256(normalised, key, keylen);
  } else {
    std::memcpy(normalised, key, keylen);
  }
  std::memcpy(opad_, normalised, kHmacBlockBytes);
  for (std::size_t i = 0; i < kHmacBlockBytes; ++i) {
    opad_[i] ^= kPadOp;
    normalised[i] ^= kPadIp;
  }
  inner_.init(kHmacBlockBytes, kDs);
  inner_.absorb(normalised, kHmacBlockBytes);
  secure_zero(normalised, sizeof normalised);
}

void HmacSha3_256::update(const uint8_t* data, std::size_t len) noexcept {
  inner_.absorb(data, len);
}

void HmacSha3_256::finish(uint8_t out[kHashBytes]) noexcept {
  uint8_t h[kHashBytes];
  inner_.finalize();
  inner_.squeeze(h, sizeof h);
  Sponge outer;
  outer.init(kHmacBlockBytes, kDs);
  outer.absorb(opad_, kHmacBlockBytes);
  outer.absorb(h, sizeof h);
  outer.finalize();
  outer.squeeze(out, kHashBytes);
  secure_zero(h, sizeof h);
  secure_zero(opad_, sizeof opad_);
}

void hmac_sha3_256(uint8_t out[kHashBytes], const uint8_t* key,
                   std::size_t keylen, const uint8_t* msg,
                   std::size_t msglen) noexcept {
  HmacSha3_256 h;
  h.init(key, keylen);
  h.update(msg, msglen);
  h.finish(out);
}

void hkdf_extract(uint8_t prk[kHashBytes], const uint8_t* salt,
                  std::size_t saltlen, const uint8_t* ikm,
                  std::size_t ikmlen) noexcept {
  /* RFC 5869 section 2.2: an absent salt is HashLen zero bytes. */
  if (salt == nullptr || saltlen == 0) {
    uint8_t zero_salt[kHashBytes] = {};
    hmac_sha3_256(prk, zero_salt, sizeof zero_salt, ikm, ikmlen);
    secure_zero(zero_salt, sizeof zero_salt);
    return;
  }
  hmac_sha3_256(prk, salt, saltlen, ikm, ikmlen);
}

bool hkdf_expand(uint8_t* out, std::size_t len, const uint8_t prk[kHashBytes],
                 const uint8_t* info, std::size_t infolen) noexcept {
  if (len > 255u * kHashBytes) {
    return false;
  }
  uint8_t t[kHashBytes] = {};
  std::size_t done = 0;
  uint8_t counter = 1;
  bool first = true; /* T(0) is the empty string, not 32 zero bytes */
  while (done < len) {
    HmacSha3_256 h;
    h.init(prk, kHashBytes);
    if (!first) {
      h.update(t, kHashBytes);
    }
    h.update(info, infolen);
    h.update(&counter, 1);
    h.finish(t);
    const std::size_t take =
        (len - done < kHashBytes) ? (len - done) : kHashBytes;
    std::memcpy(out + done, t, take);
    done += take;
    first = false;
    ++counter;
  }
  secure_zero(t, sizeof t);
  return true;
}

bool hkdf(uint8_t* out, std::size_t len, const uint8_t* ikm,
          std::size_t ikmlen, const uint8_t* salt, std::size_t saltlen,
          const uint8_t* info, std::size_t infolen) noexcept {
  uint8_t prk[kHashBytes];
  hkdf_extract(prk, salt, saltlen, ikm, ikmlen);
  const bool ok = hkdf_expand(out, len, prk, info, infolen);
  secure_zero(prk, sizeof prk);
  return ok;
}

} // namespace geodesic::core
