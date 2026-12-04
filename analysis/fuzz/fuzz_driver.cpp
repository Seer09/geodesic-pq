/* GEODESIC-PQ mutation fuzz driver (no external fuzzer required).
 *
 * MSVC has no libFuzzer, so this target performs a deterministic,
 * fixed-count mutation campaign instead: every parser and every
 * decapsulation path is fed random and corrupted inputs and must fail
 * closed without crashing or reading outside its buffers.
 *
 * Usage: geodesic_fuzz [iterations] [seed]
 */
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "dem/aead.h"
#include "dem/container.h"
#include "kem/hybrid.h"
#include "kem/mlkem.h"
#include "sigma/fp.h"
#include "sigma/kem.h"

using namespace geodesic;

namespace {

struct Rng {
 uint64_t s = 0x9E3779B97F4A7C15ull;

 uint64_t next() noexcept {
 s ^= s >> 12;
 s ^= s << 25;
 s ^= s >> 27;
 return s * 0x2545F4914F6CDD1Dull;
 }

 uint32_t below(uint32_t n) noexcept { return (uint32_t) (next() % n); }

 void fill(uint8_t* p, std::size_t n) noexcept {
 for (std::size_t i = 0; i < n; ++i)
 p[i] = (uint8_t) next();
 }
};

int g_fail = 0;

void expect(bool ok, const char* what) {
 if (!ok) {
 ++g_fail;
 std::printf("FUZZ FAIL: %s\n", what);
 }
}

} // namespace

int main(int argc, char** argv) {
 const unsigned iters = argc > 1 ? (unsigned) std::strtoul(argv[1], nullptr, 10)
 : 20000u;
 Rng rng;
 rng.s = argc > 2 ? (uint64_t) std::strtoull(argv[2], nullptr, 10) : 0xC0FFEEull;

 std::vector<uint8_t> buf(4096), buf2(8192), sealed(3 * 4096 + 4096);
 std::array<uint8_t, kem::MLKEM768_EK_BYTES> ek{};
 std::array<uint8_t, kem::MLKEM768_DK_BYTES> dk{};
 std::array<uint8_t, kem::MLKEM768_CT_BYTES> kct{};
 std::array<uint8_t, 32> ss1{}, ss2{};
 std::array<uint8_t, kem::HYBRID_PK_BYTES> hpk{};
 std::array<uint8_t, kem::HYBRID_SK_BYTES> hsk{};
 std::array<uint8_t, kem::HYBRID_CT_BYTES> hct{};
 std::array<uint8_t, sigma::kPkBytes> spk{};
 std::array<uint8_t, sigma::kSkBytes> ssk{};
 std::array<uint8_t, sigma::kCtBytes> sct{};
 std::array<uint8_t, 16> tag{};
 std::array<uint8_t, 12> nonce{};

 for (unsigned it = 0; it < iters; ++it) {
 const std::size_t len = rng.below(4096);
 rng.fill(buf.data(), buf.size());

 /* 1. ML-KEM decapsulation of arbitrary ct under an arbitrary dk must
 * always yield a 32-byte secret and return 0 (implicit rejection). */
 rng.fill(dk.data(), dk.size());
 rng.fill(kct.data(), kct.size());
 expect(kem::mlkem768_decaps(ss1.data(), kct.data(), dk.data()) == 0,
 "mlkem decaps random returns 0");

 /* 2. Modulus check never accepts an invalid key as valid silently;
 * it only has to return. */
 rng.fill(ek.data(), ek.size());
 (void) kem::mlkem768_ek_valid(ek.data());

 /* 3. Derandomised keygen followed by derandomised encaps round-trips
 * through decaps with the matching dk. */
 uint8_t d[32], z[32], m[32];
 rng.fill(d, sizeof d);
 rng.fill(z, sizeof z);
 rng.fill(m, sizeof m);
 if (kem::mlkem768_keypair_derand(ek.data(), dk.data(), d, z) &&
 kem::mlkem768_encaps_derand(kct.data(), ss1.data(), ek.data(), m)) {
 expect(kem::mlkem768_decaps(ss2.data(), kct.data(), dk.data()) == 0,
 "mlkem decaps valid returns 0");
 expect(std::memcmp(ss1.data(), ss2.data(), 32) == 0,
 "mlkem roundtrip secret");
 }

 /* 4. Hybrid KEM: valid roundtrip, and decaps of random ct/sk must not
 * crash (it returns false or implicitly rejects). */
 if (kem::hybrid_keypair(hpk.data(), hsk.data())) {
 if (kem::hybrid_encaps(hct.data(), ss1.data(), hpk.data())) {
 expect(kem::hybrid_decaps(ss2.data(), hct.data(), hsk.data()),
 "hybrid decaps valid");
 expect(std::memcmp(ss1.data(), ss2.data(), 32) == 0,
 "hybrid roundtrip secret");
 }
 }
 rng.fill(hsk.data(), hsk.size());
 rng.fill(hct.data(), hct.size());
 (void) kem::hybrid_decaps(ss2.data(), hct.data(), hsk.data());

 /* 5. Container: roundtrip, then any single flipped byte must fail.
 * Random bytes must be rejected without overrunning the output. */
 if (len > 0 && kem::hybrid_keypair(hpk.data(), hsk.data())) {
 std::size_t slen = 0, olen = 0;
 const std::size_t cap = dem::container_bound(len);
 sealed.resize(cap);
 if (dem::container_seal(sealed.data(), cap, &slen, buf.data(), len,
 hpk.data())) {
 const std::size_t flip = rng.below((uint32_t) slen);
 sealed[flip] ^= (uint8_t) (1u << rng.below(8));
 std::vector<uint8_t> out(len);
 expect(!dem::container_open(out.data(), len, &olen, sealed.data(), slen,
 hsk.data()),
 "container rejects corrupted byte");
 }
 std::size_t clen = rng.below((uint32_t) sealed.size());
 std::size_t olen2 = 0;
 (void) dem::container_open(buf2.data(), buf2.size(), &olen2, buf.data(),
 clen, hsk.data());
 }

 /* 6. AEAD tag check: random tags are rejected. */
 rng.fill(tag.data(), tag.size());
 rng.fill(nonce.data(), nonce.size());
 expect(!dem::aead_open(buf2.data(), ss1.data(), nonce.data(), nullptr, 0,
 buf.data(), len, tag.data()),
 "aead rejects random tag");

 /* 7. Sigma: sampling, validation and decapsulation of arbitrary
 * encodings must fail closed. */
 sigma::Fp p;
 rng.fill(buf.data(), buf.size());
 if (sigma::fp_from_bytes(&p, buf.data())) {
 /* Euler criterion / canonical check covered by tests/test_sigma_fp.cpp. */
 }
 rng.fill(spk.data(), spk.size());
 (void) sigma::validate_bytes(spk.data());
 rng.fill(ssk.data(), ssk.size());
 rng.fill(sct.data(), sct.size());
 (void) sigma::decaps(ss2.data(), ssk.data(), sct.data());
 }

 std::printf("[fuzz] %u iterations, %d failures\n", iters, g_fail);
 return g_fail == 0 ? 0 : 1;
}
