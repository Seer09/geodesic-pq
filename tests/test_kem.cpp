#include <cstdlib>
#include <cstring>

#include "harness.h"
#include "kem/mlkem.h"
#include "lat/compress.h"
#include "lat/reduce.h"
#include "lat/sample.h"
#include "lat/serialize.h"

using namespace geodesic;

namespace {

/* Centred representative of a mod q, in (-q/2, q/2]. */
int centred(int a) {
  int e = a % lat::KYBER_Q;
  if (e < 0) {
    e += lat::KYBER_Q;
  }
  if (e > lat::KYBER_Q / 2) {
    e -= lat::KYBER_Q;
  }
  return e;
}

void make_seed(uint8_t* out, unsigned base) {
  for (int i = 0; i < 32; ++i) {
    out[i] = static_cast<uint8_t>(base + 7u * static_cast<unsigned>(i));
  }
}

} // namespace

int test_kem() {
  gt::begin_suite();

  /* Compress_d / Decompress_d: range, idempotence and the rounding bound. */
  for (unsigned d : {1u, 4u, 10u}) {
    int bad = 0;
    int maxerr = 0;
    const int mask = (1 << d) - 1;
    for (int x = 0; x < lat::KYBER_Q; ++x) {
      const int16_t y = lat::compress_d(static_cast<int16_t>(x), d);
      if (y < 0 || y > mask) {
        ++bad;
      }
      const int16_t z = lat::decompress_d(y, d);
      const int back = lat::compress_d(z, d);
      if (back != y) {
        ++bad;
      }
      const int err = centred(x - z);
      const int mag = err < 0 ? -err : err;
      if (mag > maxerr) {
        maxerr = mag;
      }
    }
    CHECK(bad == 0);
    /* Rounding error is at most q / 2^(d+1). */
    CHECK(maxerr <= (lat::KYBER_Q >> (d + 1)) + 1);
  }

  /* ByteEncode_d bit order: coefficient 1 of a 12-bit poly lands in the high
   * nibble of the second byte. */
  {
    int16_t a[256] = {};
    uint8_t buf[384];
    std::memset(buf, 0, sizeof buf);
    a[1] = 1;
    lat::poly_encode(a, buf, 12);
    CHECK(buf[0] == 0);
    CHECK(buf[1] == 0x10);
    CHECK(buf[2] == 0);

    int16_t b[256];
    lat::poly_decode(b, buf, 12);
    CHECK(b[1] == 1);
    CHECK(b[0] == 0);
  }

  /* Every width round-trips on values inside its range. */
  for (unsigned d : {1u, 4u, 10u, 12u}) {
    int16_t a[256];
    int16_t b[256];
    uint8_t buf[384];
    int bad = 0;
    const int mask = (1 << d) - 1;
    for (int trial = 0; trial < 8; ++trial) {
      for (int i = 0; i < 256; ++i) {
        a[i] = static_cast<int16_t>((static_cast<unsigned>(i) * 2654435761u +
                                     static_cast<unsigned>(trial) * 40503u) &
                                    static_cast<unsigned>(mask));
      }
      lat::poly_encode(a, buf, d);
      lat::poly_decode(b, buf, d);
      for (int i = 0; i < 256; ++i) {
        if (a[i] != b[i]) {
          ++bad;
        }
      }
    }
    if (bad != 0) {
      std::printf("[kem ] encode width %u: %d mismatches\n", d, bad);
    }
    CHECK(bad == 0);
  }

  /* Sampling: ranges and (loosely) the CBD mean. */
  {
    int16_t a[256];
    int bad = 0;
    int64_t sum = 0;
    for (int trial = 0; trial < 32; ++trial) {
      uint8_t buf[128];
      for (int i = 0; i < 128; ++i) {
        buf[i] = static_cast<uint8_t>((i * 37 + trial * 11) & 0xFF);
      }
      lat::sample_cbd2(a, buf);
      for (int i = 0; i < 256; ++i) {
        if (a[i] < -2 || a[i] > 2) {
          ++bad;
        }
        sum += a[i];
      }
    }
    CHECK(bad == 0);
    /* 8192 samples from a zero-mean distribution: the sum should be small. */
    CHECK(sum > -8192 && sum < 8192);

    uint8_t rho[32];
    make_seed(rho, 3);
    int badu = 0;
    for (uint8_t x = 0; x < 3; ++x) {
      for (uint8_t y = 0; y < 3; ++y) {
        lat::sample_uniform_ntt(a, rho, x, y);
        for (int i = 0; i < 256; ++i) {
          if (a[i] < 0 || a[i] >= lat::KYBER_Q) {
            ++badu;
          }
        }
      }
    }
    CHECK(badu == 0);
  }

  /* Sizes pinned to FIPS 203 for ML-KEM-768. */
  CHECK(kem::MLKEM768_EK_BYTES == 1184);
  CHECK(kem::MLKEM768_DK_BYTES == 2400);
  CHECK(kem::MLKEM768_CT_BYTES == 1088);
  CHECK(kem::MLKEM768_SS_BYTES == 32);

  uint8_t d[32];
  uint8_t z[32];
  uint8_t m[32];
  make_seed(d, 1);
  make_seed(z, 200);
  make_seed(m, 99);

  uint8_t ek[kem::MLKEM768_EK_BYTES];
  uint8_t dk[kem::MLKEM768_DK_BYTES];
  uint8_t ct[kem::MLKEM768_CT_BYTES];
  uint8_t ss1[32];
  uint8_t ss2[32];
  uint8_t ss3[32];

  CHECK(kem::mlkem768_keypair_derand(ek, dk, d, z));
  CHECK(kem::mlkem768_ek_valid(ek));
  CHECK(kem::mlkem768_encaps_derand(ct, ss1, ek, m));
  CHECK(kem::mlkem768_decaps(ss2, ct, dk) == 0);
  CHECK(std::memcmp(ss1, ss2, 32) == 0);

  /* The whole pipeline is deterministic given its seeds. */
  {
    uint8_t ek2[kem::MLKEM768_EK_BYTES];
    uint8_t dk2[kem::MLKEM768_DK_BYTES];
    uint8_t ct2[kem::MLKEM768_CT_BYTES];
    uint8_t ss4[32];
    CHECK(kem::mlkem768_keypair_derand(ek2, dk2, d, z));
    CHECK(std::memcmp(ek, ek2, sizeof ek) == 0);
    CHECK(std::memcmp(dk, dk2, sizeof dk) == 0);
    CHECK(kem::mlkem768_encaps_derand(ct2, ss4, ek, m));
    CHECK(std::memcmp(ct, ct2, sizeof ct) == 0);
    CHECK(std::memcmp(ss1, ss4, 32) == 0);
  }

  /* Implicit rejection: a corrupted ciphertext yields a different but
   * deterministic shared secret, never a failure. */
  {
    uint8_t bad[kem::MLKEM768_CT_BYTES];
    std::memcpy(bad, ct, sizeof bad);
    bad[0] ^= 0x01;
    uint8_t ssa[32];
    uint8_t ssb[32];
    CHECK(kem::mlkem768_decaps(ssa, bad, dk) == 0);
    CHECK(kem::mlkem768_decaps(ssb, bad, dk) == 0);
    CHECK(std::memcmp(ssa, ss1, 32) != 0);
    CHECK(std::memcmp(ssa, ssb, 32) == 0);

    std::memcpy(bad, ct, sizeof bad);
    bad[kem::MLKEM768_CT_BYTES - 1] ^= 0x80;
    CHECK(kem::mlkem768_decaps(ss3, bad, dk) == 0);
    CHECK(std::memcmp(ss3, ss1, 32) != 0);
    CHECK(std::memcmp(ss3, ssa, 32) != 0);
  }

  /* The rejection key depends on z from the decapsulation key. */
  {
    uint8_t dk2[kem::MLKEM768_DK_BYTES];
    std::memcpy(dk2, dk, sizeof dk2);
    dk2[2368] ^= 0x01;
    uint8_t bad[kem::MLKEM768_CT_BYTES];
    std::memcpy(bad, ct, sizeof bad);
    bad[0] ^= 0x01;
    uint8_t ssz[32];
    CHECK(kem::mlkem768_decaps(ssz, bad, dk2) == 0);
    CHECK(std::memcmp(ssz, ss1, 32) != 0);
  }

  /* A non-canonical 12-bit encoding is rejected before encryption. */
  {
    uint8_t bad_ek[kem::MLKEM768_EK_BYTES];
    std::memcpy(bad_ek, ek, sizeof bad_ek);
    std::memset(bad_ek, 0xFF, 384);
    CHECK(!kem::mlkem768_ek_valid(bad_ek));
    uint8_t badct[kem::MLKEM768_CT_BYTES];
    std::memset(badct, 0x5A, sizeof badct);
    uint8_t badss[32];
    std::memset(badss, 0x5A, sizeof badss);
    CHECK(!kem::mlkem768_encaps_derand(badct, badss, bad_ek, m));
    /* Outputs are untouched on failure. */
    CHECK(badct[0] == 0x5A && badss[0] == 0x5A);
  }

  /* Randomised entry points agree end to end. */
  {
    uint8_t rek[kem::MLKEM768_EK_BYTES];
    uint8_t rdk[kem::MLKEM768_DK_BYTES];
    uint8_t rct[kem::MLKEM768_CT_BYTES];
    uint8_t s1[32];
    uint8_t s2[32];
    CHECK(kem::mlkem768_keypair(rek, rdk));
    CHECK(kem::mlkem768_encaps(rct, s1, rek));
    CHECK(kem::mlkem768_decaps(s2, rct, rdk) == 0);
    CHECK(std::memcmp(s1, s2, 32) == 0);
  }

  std::printf("[kem ] ek %s\n", gt::to_hex(ek, 8).c_str());
  std::printf("[kem ] ct %s\n", gt::to_hex(ct, 8).c_str());
  std::printf("[kem ] ss %s\n", gt::to_hex(ss1, 32).c_str());

  return gt::summary("kem");
}
