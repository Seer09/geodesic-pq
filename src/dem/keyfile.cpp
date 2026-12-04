#include "dem/keyfile.h"

#include <cstring>

#include "core/ct.h"
#include "core/kdf.h"
#include "core/random.h"
#include "dem/aead.h"

namespace geodesic::dem {
namespace {

constexpr char kMagic[kKeyfileMagicBytes] = {'G', 'E', 'O', 'D', 'E', 'S',
                                             'I', 'C', '-', 'S', 'K'};
constexpr uint8_t kVersion = 1;
constexpr std::size_t kTagOffset =
    kKeyfileMagicBytes + 1 + 4 + kKeyfileSaltBytes + kNonceLen;
constexpr std::size_t kNonceOffset = kKeyfileMagicBytes + 1 + 4 + kKeyfileSaltBytes;
constexpr std::size_t kSaltOffset = kKeyfileMagicBytes + 1 + 4;
constexpr std::size_t kIterOffset = kKeyfileMagicBytes + 1;

static_assert(kTagOffset == 44);
static_assert(kNonceOffset == 32);
static_assert(kSaltOffset == 16);
static_assert(kIterOffset == 12);
static_assert(kTagOffset + kTagLen == kKeyfileHeaderBytes);

void store32_le(uint8_t* p, uint32_t v) noexcept {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v >> 16);
  p[3] = static_cast<uint8_t>(v >> 24);
}

uint32_t load32_le(const uint8_t* p) noexcept {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

} // namespace

bool keyfile_is_sealed(const uint8_t* buf, std::size_t len) noexcept {
  return buf != nullptr && len >= kKeyfileMagicBytes &&
         std::memcmp(buf, kMagic, kKeyfileMagicBytes) == 0;
}

bool keyfile_seal(uint8_t* out, std::size_t outcap, std::size_t* outlen,
                  const uint8_t* in, std::size_t inlen, const uint8_t* pass,
                  std::size_t passlen) noexcept {
  if (out == nullptr || outlen == nullptr || inlen > outcap ||
      outcap - inlen < kKeyfileHeaderBytes) {
    return false;
  }
  if (in == nullptr && inlen != 0) {
    return false;
  }
  if (pass == nullptr && passlen != 0) {
    return false;
  }

  std::memcpy(out, kMagic, kKeyfileMagicBytes);
  out[kKeyfileMagicBytes] = kVersion;
  store32_le(out + kIterOffset, kKeyfileIterations);
  if (!core::random_bytes(out + kSaltOffset, kKeyfileSaltBytes) ||
      !core::random_bytes(out + kNonceOffset, kNonceLen)) {
    return false;
  }

  uint8_t key[kKeyLen];
  if (!core::pbkdf2_sha3_256(key, sizeof key, pass, passlen,
                             out + kSaltOffset, kKeyfileSaltBytes,
                             kKeyfileIterations)) {
    return false;
  }
  aead_seal(out + kKeyfileHeaderBytes, out + kTagOffset, key,
            out + kNonceOffset, out, kKeyfileAadBytes, in, inlen);
  core::secure_zero(key, sizeof key);
  *outlen = kKeyfileHeaderBytes + inlen;
  return true;
}

bool keyfile_open(uint8_t* out, std::size_t outcap, std::size_t* outlen,
                  const uint8_t* in, std::size_t inlen, const uint8_t* pass,
                  std::size_t passlen) noexcept {
  if (out == nullptr || outlen == nullptr || in == nullptr ||
      inlen < kKeyfileHeaderBytes) {
    return false;
  }
  if (std::memcmp(in, kMagic, kKeyfileMagicBytes) != 0 ||
      in[kKeyfileMagicBytes] != kVersion) {
    return false;
  }
  const uint32_t iterations = load32_le(in + kIterOffset);
  if (iterations == 0 || iterations > kKeyfileMaxIterations) {
    return false;
  }
  if (pass == nullptr && passlen != 0) {
    return false;
  }
  const std::size_t ctlen = inlen - kKeyfileHeaderBytes;
  if (ctlen > outcap) {
    return false;
  }

  uint8_t key[kKeyLen];
  if (!core::pbkdf2_sha3_256(key, sizeof key, pass, passlen,
                             in + kSaltOffset, kKeyfileSaltBytes,
                             iterations)) {
    return false;
  }
  const bool ok = aead_open(out, key, in + kNonceOffset, in, kKeyfileAadBytes,
                            in + kKeyfileHeaderBytes, ctlen, in + kTagOffset);
  core::secure_zero(key, sizeof key);
  if (!ok) {
    return false;
  }
  *outlen = ctlen;
  return true;
}

} // namespace geodesic::dem