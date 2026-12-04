#include "geodesic/geodesic.h"

#include <cstring>

#include "core/keccak.h"

namespace {

struct Hex {
  const char* text;
  std::size_t len;
};

bool matches(const uint8_t* got, const Hex& want) {
  for (std::size_t i = 0; i < want.len; ++i) {
    const char hi = want.text[2 * i];
    const char lo = want.text[2 * i + 1];
    auto nib = [](char c) -> uint8_t {
      if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
      if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
      if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
      return 0xFF;
    };
    const uint8_t expect = static_cast<uint8_t>((nib(hi) << 4) | nib(lo));
    if (got[i] != expect) {
      return false;
    }
  }
  return true;
}

}  // namespace

extern "C" const char* geodesic_version(void) { return "0.1.0"; }

extern "C" int geodesic_selftest(void) {
  using namespace geodesic::core;

  uint8_t out[64];

  sha3_256(out, nullptr, 0);
  if (!matches(out, {"a7ffc6f8bf1ed76651c14756a061d662"
                     "f580ff4de43b49fa82d80a4b80f8434a",
                     32})) {
    return 1;
  }

  sha3_512(out, nullptr, 0);
  if (!matches(out, {"a69f73cca23a9ac5c8b567dc185a756e"
                     "97c982164fe25859e0d1dcc1475c80a6"
                     "15b2123af1f5f94c11e3e9402c3ac558"
                     "f500199d95b6d3e301758586281dcd26",
                     64})) {
    return 2;
  }

  shake128(out, 32, nullptr, 0);
  if (!matches(out, {"7f9c2ba4e88f827d616045507605853e"
                     "d73b8093f6efbc88eb1a6eacfa66ef26",
                     32})) {
    return 3;
  }

  shake256(out, 32, nullptr, 0);
  if (!matches(out, {"46b9dd2b0ba88d13233b3feb743eeb24"
                     "3fcd52ea62b81b82b50c27646ed5762f",
                     32})) {
    return 4;
  }

  return 0;
}
