/* GEODESIC hybrid KEM tests: combiner vector, roundtrip, determinism,
 * tamper resistance and invalid-input handling. */
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "core/hkdf.h"
#include "kem/hybrid.h"
#include "harness.h"

using namespace geodesic::kem;

namespace {

void test_sizes() {
  CHECK(HYBRID_PK_BYTES == 1184 + 32);
  CHECK(HYBRID_SK_BYTES == 2400 + 32 + 32);
  CHECK(HYBRID_CT_BYTES == 1088 + 32);
  CHECK(HYBRID_SS_BYTES == 32);
}

/* The combiner must match the published transcript construction; this
 * vector was produced by Python hmac/sha3 over the same inputs. */
void test_combiner_vector() {
  uint8_t ss_l[32], ss_x[32];
  for (int i = 0; i < 32; ++i) {
    ss_l[i] = static_cast<uint8_t>(i);
    ss_x[i] = static_cast<uint8_t>(0x20 + i);
  }
  std::vector<uint8_t> ct(HYBRID_CT_BYTES), pk(HYBRID_PK_BYTES);
  for (std::size_t i = 0; i < ct.size(); ++i) {
    ct[i] = static_cast<uint8_t>((i * 7 + 3) & 0xff);
  }
  for (std::size_t i = 0; i < pk.size(); ++i) {
    pk[i] = static_cast<uint8_t>((i * 11 + 5) & 0xff);
  }
  uint8_t ss[HYBRID_SS_BYTES];
  hybrid_combine(ss, ss_l, ss_x, ct.data(), pk.data());
  gt::check_hex(ss, sizeof ss,
                "d2cc5cc9110d47cffebc15cee11f0863f931c7b90c94dd06ec4d01627dd6672a",
                "hybrid combiner");
}

void test_derand_determinism() {
  std::vector<uint8_t> pk1(HYBRID_PK_BYTES), sk1(HYBRID_SK_BYTES);
  std::vector<uint8_t> pk2(HYBRID_PK_BYTES), sk2(HYBRID_SK_BYTES);
  uint8_t d[32], z[32], xs[32];
  for (int i = 0; i < 32; ++i) {
    d[i] = static_cast<uint8_t>(i + 1);
    z[i] = static_cast<uint8_t>(i + 33);
    xs[i] = static_cast<uint8_t>(i + 65);
  }
  CHECK(hybrid_keypair_derand(pk1.data(), sk1.data(), d, z, xs));
  CHECK(hybrid_keypair_derand(pk2.data(), sk2.data(), d, z, xs));
  CHECK(std::memcmp(pk1.data(), pk2.data(), HYBRID_PK_BYTES) == 0);
  CHECK(std::memcmp(sk1.data(), sk2.data(), HYBRID_SK_BYTES) == 0);

  /* The embedded ML-KEM encapsulation key occupies dk[1152 .. 1152+1184). */
  CHECK(std::memcmp(sk1.data() + 1152, pk1.data(), MLKEM768_EK_BYTES) == 0);

  uint8_t m[32], es[32];
  for (int i = 0; i < 32; ++i) {
    m[i] = static_cast<uint8_t>(i + 97);
    es[i] = static_cast<uint8_t>(i + 129);
  }
  std::vector<uint8_t> ct1(HYBRID_CT_BYTES), ct2(HYBRID_CT_BYTES);
  uint8_t ss1[HYBRID_SS_BYTES], ss2[HYBRID_SS_BYTES], ssd[HYBRID_SS_BYTES];
  CHECK(hybrid_encaps_derand(ct1.data(), ss1, pk1.data(), m, es));
  CHECK(hybrid_encaps_derand(ct2.data(), ss2, pk1.data(), m, es));
  CHECK(std::memcmp(ct1.data(), ct2.data(), HYBRID_CT_BYTES) == 0);
  CHECK(std::memcmp(ss1, ss2, HYBRID_SS_BYTES) == 0);
  CHECK(hybrid_decaps(ssd, ct1.data(), sk1.data()));
  CHECK(std::memcmp(ss1, ssd, HYBRID_SS_BYTES) == 0);
}

void test_roundtrip() {
  std::vector<uint8_t> pk(HYBRID_PK_BYTES), sk(HYBRID_SK_BYTES);
  CHECK(hybrid_keypair(pk.data(), sk.data()));
  for (int iter = 0; iter < 4; ++iter) {
    std::vector<uint8_t> ct(HYBRID_CT_BYTES);
    uint8_t ss[HYBRID_SS_BYTES], back[HYBRID_SS_BYTES];
    CHECK(hybrid_encaps(ct.data(), ss, pk.data()));
    CHECK(hybrid_decaps(back, ct.data(), sk.data()));
    CHECK(std::memcmp(ss, back, HYBRID_SS_BYTES) == 0);

    /* Distinct encryptions of the same key must not repeat. */
    if (iter == 0) {
      std::vector<uint8_t> ct2(HYBRID_CT_BYTES);
      uint8_t ss2[HYBRID_SS_BYTES];
      CHECK(hybrid_encaps(ct2.data(), ss2, pk.data()));
      CHECK(std::memcmp(ct.data(), ct2.data(), HYBRID_CT_BYTES) != 0);
      CHECK(std::memcmp(ss, ss2, HYBRID_SS_BYTES) != 0);
    }
  }
}

void test_tamper() {
  std::vector<uint8_t> pk(HYBRID_PK_BYTES), sk(HYBRID_SK_BYTES);
  CHECK(hybrid_keypair(pk.data(), sk.data()));
  std::vector<uint8_t> ct(HYBRID_CT_BYTES);
  uint8_t ss[HYBRID_SS_BYTES], bad_ss[HYBRID_SS_BYTES];
  CHECK(hybrid_encaps(ct.data(), ss, pk.data()));

  /* ML-KEM ciphertext bit flip: implicit rejection yields a different key. */
  std::vector<uint8_t> t1 = ct;
  t1[10] ^= 0x01;
  CHECK(hybrid_decaps(bad_ss, t1.data(), sk.data()));
  CHECK(std::memcmp(ss, bad_ss, HYBRID_SS_BYTES) != 0);

  /* X25519 ephemeral key bit flip: DH output changes. */
  std::vector<uint8_t> t2 = ct;
  t2[MLKEM768_CT_BYTES + 4] ^= 0x04;
  CHECK(hybrid_decaps(bad_ss, t2.data(), sk.data()));
  CHECK(std::memcmp(ss, bad_ss, HYBRID_SS_BYTES) != 0);

  /* Low-order X25519 point is rejected rather than combined. */
  std::vector<uint8_t> t3 = ct;
  std::memset(t3.data() + MLKEM768_CT_BYTES, 0, 32);
  CHECK(!hybrid_decaps(bad_ss, t3.data(), sk.data()));
}

void test_invalid_inputs() {
  std::vector<uint8_t> pk(HYBRID_PK_BYTES), sk(HYBRID_SK_BYTES);
  CHECK(hybrid_keypair(pk.data(), sk.data()));
  std::vector<uint8_t> ct(HYBRID_CT_BYTES);
  uint8_t ss[HYBRID_SS_BYTES];

  /* All-ones ML-KEM key: every 12-bit coefficient exceeds q = 3329. */
  std::vector<uint8_t> bad_pk = pk;
  std::memset(bad_pk.data(), 0xff, 384);
  CHECK(!hybrid_encaps(ct.data(), ss, bad_pk.data()));

  /* Low-order X25519 public key (all-zero u-coordinate). */
  std::vector<uint8_t> low_pk = pk;
  std::memset(low_pk.data() + MLKEM768_EK_BYTES, 0, 32);
  CHECK(!hybrid_encaps(ct.data(), ss, low_pk.data()));

  /* A different secret key must not recover the agreed secret. */
  std::vector<uint8_t> pk2(HYBRID_PK_BYTES), sk2(HYBRID_SK_BYTES);
  CHECK(hybrid_keypair(pk2.data(), sk2.data()));
  uint8_t ss_good[HYBRID_SS_BYTES], ss_bad[HYBRID_SS_BYTES];
  CHECK(hybrid_encaps(ct.data(), ss_good, pk.data()));
  CHECK(hybrid_decaps(ss_bad, ct.data(), sk2.data()));
  CHECK(std::memcmp(ss_good, ss_bad, HYBRID_SS_BYTES) != 0);
}

} // namespace

int test_hybrid() {
  gt::begin_suite();
  test_sizes();
  test_combiner_vector();
  test_derand_determinism();
  test_roundtrip();
  test_tamper();
  test_invalid_inputs();
  return gt::summary("hybrid");
}
