#include "core/kdf.h"

#include <cstring>

#include "core/ct.h"
#include "core/hkdf.h"

namespace geodesic::core {
namespace {

void store32_be(uint8_t out[4], uint32_t v) noexcept {
  out[0] = static_cast<uint8_t>(v >> 24);
  out[1] = static_cast<uint8_t>(v >> 16);
  out[2] = static_cast<uint8_t>(v >> 8);
  out[3] = static_cast<uint8_t>(v);
}

} // namespace

bool pbkdf2_sha3_256(uint8_t* out, std::size_t outlen, const uint8_t* pass,
                     std::size_t passlen, const uint8_t* salt,
                     std::size_t saltlen, uint32_t iterations) noexcept {
  if (out == nullptr && outlen != 0) {
    return false;
  }
  if (outlen > kPbkdf2MaxBytes || iterations == 0) {
    return false;
  }
  if (pass == nullptr && passlen != 0) {
    return false;
  }
  if (salt == nullptr && saltlen != 0) {
    return false;
  }
  if (outlen == 0) {
    return true;
  }

  const std::size_t blocks = (outlen + kHashBytes - 1) / kHashBytes;
  HmacSha3_256 prf;
  for (std::size_t bi = 1; bi <= blocks; ++bi) {
    uint8_t index[4];
    uint8_t u[kHashBytes];
    uint8_t t[kHashBytes];
    store32_be(index, static_cast<uint32_t>(bi));

    prf.init(pass, passlen);
    prf.update(salt, saltlen);
    prf.update(index, sizeof index);
    prf.finish(u);
    std::memcpy(t, u, sizeof t);

    for (uint32_t i = 1; i < iterations; ++i) {
      prf.init(pass, passlen);
      prf.update(u, sizeof u);
      prf.finish(u);
      for (std::size_t j = 0; j < kHashBytes; ++j) {
        t[j] ^= u[j];
      }
    }

    const std::size_t pos = (bi - 1) * kHashBytes;
    const std::size_t take =
        (outlen - pos < kHashBytes) ? outlen - pos : kHashBytes;
    std::memcpy(out + pos, t, take);

    secure_zero(u, sizeof u);
    secure_zero(t, sizeof t);
    secure_zero(index, sizeof index);
  }
  return true;
}

} // namespace geodesic::core