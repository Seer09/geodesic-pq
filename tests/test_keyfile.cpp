/* Sealed secret-key file format: layout, roundtrip and tamper behaviour. */
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "dem/keyfile.h"
#include "harness.h"

using namespace geodesic::dem;

namespace {

std::vector<uint8_t> pattern(std::size_t n) {
  std::vector<uint8_t> v(n);
  for (std::size_t i = 0; i < n; ++i) {
    v[i] = static_cast<uint8_t>(i * 7 + 3);
  }
  return v;
}

std::vector<uint8_t> seal(const std::vector<uint8_t>& pt, const char* pass) {
  std::vector<uint8_t> out(keyfile_bound(pt.size()));
  std::size_t n = 0;
  const bool ok = keyfile_seal(out.data(), out.size(), &n, pt.data(),
                               pt.size(),
                               reinterpret_cast<const uint8_t*>(pass),
                               std::strlen(pass));
  CHECK(ok);
  CHECK(n == keyfile_bound(pt.size()));
  out.resize(n);
  return out;
}

bool open(const std::vector<uint8_t>& blob, std::vector<uint8_t>* pt,
          const char* pass) {
  std::vector<uint8_t> buf(blob.size() < kKeyfileHeaderBytes
                               ? kKeyfileHeaderBytes + 1
                               : blob.size());
  std::size_t n = 0;
  const bool ok = keyfile_open(buf.data(), buf.size(), &n, blob.data(),
                               blob.size(),
                               reinterpret_cast<const uint8_t*>(pass),
                               std::strlen(pass));
  if (ok) {
    pt->assign(buf.begin(), buf.begin() + n);
  }
  return ok;
}

} // namespace

int test_keyfile() {
  gt::begin_suite();

  CHECK(keyfile_bound(0) == kKeyfileHeaderBytes);
  CHECK(keyfile_bound(2464) == kKeyfileHeaderBytes + 2464);

  const std::vector<uint8_t> empty;
  CHECK(!keyfile_is_sealed(nullptr, 0));
  CHECK(!keyfile_is_sealed(empty.data(), 0));
  const auto zeros = pattern(2464);
  CHECK(!keyfile_is_sealed(zeros.data(), zeros.size()));

  for (std::size_t n : {std::size_t(0), std::size_t(37), std::size_t(2464)}) {
    const auto pt = pattern(n);
    const auto blob = seal(pt, "correct horse battery staple");
    CHECK(blob.size() == kKeyfileHeaderBytes + n);
    CHECK(keyfile_is_sealed(blob.data(), blob.size()));
    CHECK(std::memcmp(blob.data(), "GEODESIC-SK", 11) == 0);
    CHECK(blob[11] == 1);
    const uint32_t iters = static_cast<uint32_t>(blob[12]) |
                           (static_cast<uint32_t>(blob[13]) << 8) |
                           (static_cast<uint32_t>(blob[14]) << 16) |
                           (static_cast<uint32_t>(blob[15]) << 24);
    CHECK(iters == kKeyfileIterations);

    std::vector<uint8_t> got;
    CHECK(open(blob, &got, "correct horse battery staple"));
    CHECK(got == pt);

    CHECK(!open(blob, &got, "wrong passphrase"));
  }

  /* Every header field and the ciphertext body are authenticated. */
  const auto pt = pattern(96);
  const auto blob = seal(pt, "tamper-check");
  std::vector<uint8_t> got;
  for (std::size_t off : {std::size_t(0), std::size_t(12), std::size_t(16),
                          std::size_t(44),
                          std::size_t(kKeyfileHeaderBytes) + 95}) {
    auto bad = blob;
    bad[off] ^= 0x01;
    CHECK(!open(bad, &got, "tamper-check"));
  }

  auto truncated = blob;
  truncated.resize(kKeyfileHeaderBytes - 1);
  CHECK(!open(truncated, &got, "tamper-check"));
  truncated = blob;
  truncated.pop_back();
  CHECK(!open(truncated, &got, "tamper-check"));

  auto extended = blob;
  extended.push_back(0);
  CHECK(!open(extended, &got, "tamper-check"));

  /* Bad version and an iteration count above the cap are rejected. */
  auto bad_version = blob;
  bad_version[11] = 2;
  CHECK(!open(bad_version, &got, "tamper-check"));
  auto huge_iters = blob;
  huge_iters[12] = 0xFF;
  huge_iters[13] = 0xFF;
  huge_iters[14] = 0xFF;
  huge_iters[15] = 0x7F;
  CHECK(!open(huge_iters, &got, "tamper-check"));

  /* Output-capacity checks: sealing and opening into a short buffer fails
   * without writing anything. */
  std::vector<uint8_t> short_out(kKeyfileHeaderBytes - 1);
  std::size_t n = 0;
  CHECK(!keyfile_seal(short_out.data(), short_out.size(), &n, pt.data(),
                      pt.size(),
                      reinterpret_cast<const uint8_t*>("pw"), 2));
  std::vector<uint8_t> tight(pt.size() - 1);
  CHECK(!keyfile_open(tight.data(), tight.size(), &n, blob.data(),
                      blob.size(),
                      reinterpret_cast<const uint8_t*>("tamper-check"),
                      12));

  /* A null passphrase buffer with a non-zero length is rejected. */
  std::vector<uint8_t> roomy(keyfile_bound(pt.size()));
  CHECK(!keyfile_seal(roomy.data(), roomy.size(), &n, pt.data(), pt.size(),
                      nullptr, 1));
  CHECK(!keyfile_open(roomy.data(), roomy.size(), &n, nullptr, 0, nullptr,
                      0));

  return gt::summary("keyfile");
}