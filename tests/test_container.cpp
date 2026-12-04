/* GEODESIC-PQ container tests: bounds, roundtrip at every chunk boundary,
 * framing re-derivation, tamper/truncation rejection, invalid inputs. */
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "core/hkdf.h"
#include "core/random.h"
#include "dem/aead.h"
#include "dem/container.h"
#include "harness.h"
#include "kem/hybrid.h"

using namespace geodesic;
using namespace geodesic::dem;

namespace {

constexpr char kKeyLabel[] = "GEODESIC-PQ DEM v1 key";

std::vector<uint8_t> make_plain(std::size_t n, uint8_t seed) {
  std::vector<uint8_t> v(n);
  uint32_t x = seed;
  for (std::size_t i = 0; i < n; ++i) {
    x = x * 1103515245u + 12345u;
    v[i] = static_cast<uint8_t>((x >> 16) & 0xff);
  }
  return v;
}

void check_roundtrip(std::size_t n) {
  std::vector<uint8_t> pk(kem::HYBRID_PK_BYTES), sk(kem::HYBRID_SK_BYTES);
  CHECK(kem::hybrid_keypair(pk.data(), sk.data()));
  const std::vector<uint8_t> pt = make_plain(n, static_cast<uint8_t>(n));
  const std::size_t bound = container_bound(n);
  CHECK(bound != SIZE_MAX);
  std::vector<uint8_t> ct(bound);
  std::size_t ctlen = 0;
  CHECK(container_seal(ct.data(), ct.size(), &ctlen,
                       n == 0 ? nullptr : pt.data(), n, pk.data()));
  CHECK(ctlen == bound);
  std::vector<uint8_t> back(n == 0 ? 1 : n);
  std::size_t ptlen = 0;
  CHECK(container_open(back.data(), back.size(), &ptlen, ct.data(), ctlen,
                       sk.data()));
  CHECK(ptlen == n);
  CHECK(n == 0 || std::memcmp(back.data(), pt.data(), n) == 0);

  /* A second recipient cannot open it. */
  std::vector<uint8_t> pk2(kem::HYBRID_PK_BYTES), sk2(kem::HYBRID_SK_BYTES);
  CHECK(kem::hybrid_keypair(pk2.data(), sk2.data()));
  CHECK(!container_open(back.data(), back.size(), &ptlen, ct.data(), ctlen,
                        sk2.data()));
}

void test_bounds() {
  CHECK(container_bound(0) == kHeaderBytes + kTagBytes);
  CHECK(container_bound(1) == kHeaderBytes + 1 + kTagBytes);
  CHECK(container_bound(kChunkBytes) ==
        kHeaderBytes + kChunkBytes + 2 * kTagBytes);
  CHECK(container_bound(kChunkBytes + 1) ==
        kHeaderBytes + kChunkBytes + 1 + 2 * kTagBytes);
  CHECK(kHeaderBytes == 1140);
}

void test_roundtrips() {
  check_roundtrip(0);
  check_roundtrip(1);
  check_roundtrip(1000);
  check_roundtrip(kChunkBytes - 1);
  check_roundtrip(kChunkBytes);
  check_roundtrip(kChunkBytes + 1);
  check_roundtrip(3 * kChunkBytes);
}

/* Re-derive the chunk tags from the header and session secret; this checks the
 * documented framing independently of container_open_framed. */
void test_framing() {
  std::vector<uint8_t> kem_ct(kem::HYBRID_CT_BYTES);
  for (std::size_t i = 0; i < kem_ct.size(); ++i) {
    kem_ct[i] = static_cast<uint8_t>((i * 7 + 3) & 0xff);
  }
  uint8_t salt[kSaltBytes];
  uint8_t ss[32];
  for (std::size_t i = 0; i < kSaltBytes; ++i) {
    salt[i] = static_cast<uint8_t>(0xa0 + i);
  }
  for (int i = 0; i < 32; ++i) {
    ss[i] = static_cast<uint8_t>(0x10 + i);
  }
  const std::vector<uint8_t> pt = make_plain(kChunkBytes + 7, 7);
  std::vector<uint8_t> ct(container_bound(pt.size()));
  std::size_t ctlen = 0;
  CHECK(container_seal_framed(ct.data(), ct.size(), &ctlen, pt.data(),
                              pt.size(), kem_ct.data(), salt, ss));
  CHECK(ctlen == container_bound(pt.size()));

  /* Header fields. */
  static const uint8_t kMagic[8] = {0x47, 0x45, 0x4f, 0x44,
                                    0x45, 0x53, 0x49, 0x43};
  CHECK(std::memcmp(ct.data(), kMagic, 8) == 0);
  CHECK(ct[8] == 1 && ct[9] == 1 && ct[10] == 0 && ct[11] == 0);
  CHECK(std::memcmp(ct.data() + 12, kem_ct.data(), kem_ct.size()) == 0);
  CHECK(std::memcmp(ct.data() + 12 + kem_ct.size(), salt, kSaltBytes) == 0);

  /* Derive the DEM key the same way and verify both chunk tags. */
  uint8_t prk[core::kHashBytes];
  core::hkdf_extract(prk, salt, kSaltBytes, ss, 32);
  uint8_t key[32];
  CHECK(core::hkdf_expand(key, sizeof key, prk,
                          reinterpret_cast<const uint8_t*>(kKeyLabel),
                          sizeof kKeyLabel - 1));
  std::size_t pos = kHeaderBytes;
  std::size_t outpos = 0;
  for (std::size_t idx = 0;; ++idx) {
    const std::size_t avail = ctlen - pos;
    const bool final = avail < kChunkBytes + kTagBytes;
    const std::size_t ctlen_i = final ? avail - kTagBytes : kChunkBytes;
    uint8_t aad[kHeaderBytes + 9];
    std::memcpy(aad, ct.data(), kHeaderBytes);
    for (int b = 0; b < 8; ++b) {
      aad[kHeaderBytes + b] = static_cast<uint8_t>((idx >> (8 * b)) & 0xff);
    }
    aad[kHeaderBytes + 8] = final ? 1u : 0u;
    uint8_t nonce[kNonceLen] = {};
    for (int b = 0; b < 8; ++b) {
      nonce[4 + b] = static_cast<uint8_t>((idx >> (8 * b)) & 0xff);
    }
    std::vector<uint8_t> chunk_out(ctlen_i == 0 ? 1 : ctlen_i);
    CHECK(aead_open(chunk_out.data(), key, nonce, aad, sizeof aad,
                    ct.data() + pos, ctlen_i, ct.data() + pos + ctlen_i));
    CHECK(ctlen_i == 0 ||
          std::memcmp(chunk_out.data(), pt.data() + outpos, ctlen_i) == 0);
    outpos += ctlen_i;
    pos += ctlen_i + kTagBytes;
    if (final) {
      break;
    }
  }
  CHECK(outpos == pt.size());
  CHECK(pos == ctlen);
}

void test_tamper() {
  std::vector<uint8_t> pk(kem::HYBRID_PK_BYTES), sk(kem::HYBRID_SK_BYTES);
  CHECK(kem::hybrid_keypair(pk.data(), sk.data()));
  const std::vector<uint8_t> pt = make_plain(200, 3);
  std::vector<uint8_t> ct(container_bound(pt.size()));
  std::size_t ctlen = 0;
  CHECK(container_seal(ct.data(), ct.size(), &ctlen, pt.data(), pt.size(),
                       pk.data()));
  std::vector<uint8_t> out(256);
  std::size_t outlen = 0;

  /* Each of these regions must fail authentication. */
  const std::size_t offsets[] = {0, 8, 10, 12, 12 + 100,
                                 12 + kem::HYBRID_CT_BYTES,
                                 kHeaderBytes, kHeaderBytes + 5,
                                 ctlen - 1, ctlen - kTagBytes};
  for (std::size_t off : offsets) {
    std::vector<uint8_t> bad = ct;
    bad[off] ^= 0x01;
    CHECK(!container_open(out.data(), out.size(), &outlen, bad.data(), ctlen,
                          sk.data()));
  }

  /* Truncations must not be accepted as shorter plaintexts. */
  const std::size_t drops[] = {1, kTagBytes, kHeaderBytes + kTagBytes};
  for (std::size_t drop : drops) {
    CHECK(!container_open(out.data(), out.size(), &outlen, ct.data(),
                          ctlen - drop, sk.data()));
  }

  /* Appending garbage is rejected too. */
  std::vector<uint8_t> longer = ct;
  longer.resize(ctlen + kTagBytes, 0);
  CHECK(!container_open(out.data(), out.size(), &outlen, longer.data(),
                        longer.size(), sk.data()));

  /* The framing layer accepts the same bytes with the right secret. */
  CHECK(container_open(out.data(), out.size(), &outlen, ct.data(), ctlen,
                       sk.data()));
}

void test_empty_and_exact() {
  std::vector<uint8_t> pk(kem::HYBRID_PK_BYTES), sk(kem::HYBRID_SK_BYTES);
  CHECK(kem::hybrid_keypair(pk.data(), sk.data()));

  /* An empty message still produces a header plus one tag. */
  std::vector<uint8_t> ct(container_bound(0));
  std::size_t ctlen = 0;
  CHECK(container_seal(ct.data(), ct.size(), &ctlen, nullptr, 0, pk.data()));
  CHECK(ctlen == kHeaderBytes + kTagBytes);
  std::vector<uint8_t> out(16);
  std::size_t outlen = 99;
  CHECK(container_open(out.data(), out.size(), &outlen, ct.data(), ctlen,
                       sk.data()));
  CHECK(outlen == 0);

  /* Dropping the empty final chunk is a truncation, not an empty message. */
  CHECK(!container_open(out.data(), out.size(), &outlen, ct.data(),
                        ctlen - kTagBytes, sk.data()));

  /* Exact multiple of the chunk size gains an empty final chunk. */
  std::vector<uint8_t> pt = make_plain(kChunkBytes, 9);
  std::vector<uint8_t> big(container_bound(pt.size()));
  CHECK(container_seal(big.data(), big.size(), &ctlen, pt.data(), pt.size(),
                       pk.data()));
  CHECK(ctlen == kHeaderBytes + kChunkBytes + 2 * kTagBytes);
  std::vector<uint8_t> back(pt.size());
  CHECK(container_open(back.data(), back.size(), &outlen, big.data(), ctlen,
                       sk.data()));
  CHECK(outlen == pt.size());
  CHECK(std::memcmp(back.data(), pt.data(), pt.size()) == 0);
  CHECK(!container_open(back.data(), back.size(), &outlen, big.data(),
                        ctlen - kTagBytes, sk.data()));
}

void test_invalid_inputs() {
  std::vector<uint8_t> pk(kem::HYBRID_PK_BYTES), sk(kem::HYBRID_SK_BYTES);
  CHECK(kem::hybrid_keypair(pk.data(), sk.data()));
  std::vector<uint8_t> ct(container_bound(64));
  std::size_t ctlen = 0;
  const std::vector<uint8_t> pt = make_plain(64, 1);
  CHECK(container_seal(ct.data(), ct.size(), &ctlen, pt.data(), pt.size(),
                       pk.data()));

  /* Buffer one byte too small. */
  std::vector<uint8_t> small(ctlen - 1);
  CHECK(!container_seal(small.data(), small.size(), &ctlen, pt.data(),
                        pt.size(), pk.data()));

  /* Output buffer too small for the plaintext. */
  std::vector<uint8_t> out(32);
  std::size_t outlen = 0;
  CHECK(!container_open(out.data(), out.size(), &outlen, ct.data(), ctlen,
                        sk.data()));

  /* Invalid encapsulation keys are refused before any output. */
  std::vector<uint8_t> bad_pk = pk;
  std::memset(bad_pk.data(), 0xff, 384);
  CHECK(!container_seal(ct.data(), ct.size(), &ctlen, pt.data(), pt.size(),
                        bad_pk.data()));
  bad_pk = pk;
  std::memset(bad_pk.data() + kem::MLKEM768_EK_BYTES, 0, 32);
  CHECK(!container_seal(ct.data(), ct.size(), &ctlen, pt.data(), pt.size(),
                        bad_pk.data()));

  /* Too short for a header. */
  CHECK(!container_open(out.data(), out.size(), &outlen, ct.data(), 16,
                        sk.data()));

  /* Garbage of the right length. */
  std::vector<uint8_t> zeros(ctlen, 0);
  CHECK(!container_open(out.data(), out.size(), &outlen, zeros.data(),
                        zeros.size(), sk.data()));
}

void test_random_roundtrip() {
  std::vector<uint8_t> pk(kem::HYBRID_PK_BYTES), sk(kem::HYBRID_SK_BYTES);
  CHECK(kem::hybrid_keypair(pk.data(), sk.data()));
  for (std::size_t n : {std::size_t(1), std::size_t(4096), std::size_t(70000)}) {
    std::vector<uint8_t> pt(n);
    CHECK(core::random_bytes(pt.data(), pt.size()));
    std::vector<uint8_t> ct(container_bound(n));
    std::size_t ctlen = 0;
    CHECK(container_seal(ct.data(), ct.size(), &ctlen, pt.data(), n,
                         pk.data()));
    std::vector<uint8_t> back(n);
    std::size_t outlen = 0;
    CHECK(container_open(back.data(), back.size(), &outlen, ct.data(), ctlen,
                         sk.data()));
    CHECK(outlen == n && std::memcmp(back.data(), pt.data(), n) == 0);
  }
}

} // namespace

int test_container() {
  gt::begin_suite();
  test_bounds();
  test_roundtrips();
  test_framing();
  test_tamper();
  test_empty_and_exact();
  test_invalid_inputs();
  test_random_roundtrip();
  return gt::summary("container");
}
