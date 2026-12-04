/* PBKDF2-HMAC-SHA3-256 against vectors generated independently with
 * Python's hashlib.pbkdf2_hmac("sha3_256", ...). */
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "core/kdf.h"
#include "harness.h"

using namespace geodesic::core;

namespace {

struct KdfCase {
  const char* pass;
  const char* salt;
  uint32_t iterations;
  std::size_t outlen;
  const char* expect_hex;
};

const KdfCase kCases[] = {
    {"password", "salt", 1, 32,
     "94613f3ee2ea730e0b06754f3fc816d4f87c9be9cbd8556b5d59b52330e333a8"},
    {"password", "salt", 2, 32,
     "4c915baedd1773383e77fcfe38114ca7514010adec24b47290ec170208423f76"},
    {"password", "salt", 4096, 32,
     "778b6e237a0f49621549ff70d218d2080756b9fb38d71b5d7ef447fa2254af61"},
    {"The quick brown fox jumps over the lazy dog", "salty dog", 1024, 64,
     "eb42346f884340a1c1ea9ca7bd2c164ffa4cc11036607884ee6f5b483ec97b84"
     "7d5df7391f1581f35857479b9e3f0ad5ddad0dc2debbc20f6295ee44abf29706"},
    {"", "", 3, 32,
     "63410a103f03cb21c55cd3144aea601cf8205365624b44797f02d0cff352c2dd"},
};

void run_case(const KdfCase& c) {
  std::vector<uint8_t> out(c.outlen);
  const uint8_t* pass = c.pass[0] == '\0' ? nullptr
                                          : reinterpret_cast<const uint8_t*>(c.pass);
  const std::size_t passlen = std::strlen(c.pass);
  const uint8_t* salt = c.salt[0] == '\0' ? nullptr
                                          : reinterpret_cast<const uint8_t*>(c.salt);
  const std::size_t saltlen = std::strlen(c.salt);
  CHECK(pbkdf2_sha3_256(out.data(), out.size(), pass, passlen, salt,
                        saltlen, c.iterations));
  gt::check_hex(out.data(), out.size(), c.expect_hex, "pbkdf2 vector");

  std::vector<uint8_t> again(out.size());
  CHECK(pbkdf2_sha3_256(again.data(), again.size(), pass, passlen, salt,
                        saltlen, c.iterations));
  CHECK(std::memcmp(out.data(), again.data(), out.size()) == 0);
}

} // namespace

int test_kdf() {
  gt::begin_suite();
  for (const KdfCase& c : kCases) {
    run_case(c);
  }

  /* A zero-length request is a no-op and must succeed without a buffer. */
  CHECK(pbkdf2_sha3_256(nullptr, 0, nullptr, 0, nullptr, 0, 1));

  uint8_t out[32];
  CHECK(!pbkdf2_sha3_256(out, sizeof out, nullptr, 0, nullptr, 0, 0));
  CHECK(!pbkdf2_sha3_256(nullptr, 1, nullptr, 0, nullptr, 0, 1));
  CHECK(!pbkdf2_sha3_256(out, sizeof out, nullptr, 1, nullptr, 0, 1));
  CHECK(!pbkdf2_sha3_256(out, sizeof out, nullptr, 0, nullptr, 1, 1));
  CHECK(!pbkdf2_sha3_256(out, kPbkdf2MaxBytes + 1, nullptr, 0, nullptr, 0,
                         1));

  return gt::summary("kdf");
}