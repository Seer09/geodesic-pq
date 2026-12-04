/* Sigma KEM tests: roundtrip, deterministic vectors, ciphertext validation,
* implicit rejection and sample-key consistency. */
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "core/keccak.h"
#include "harness.h"
#include "sigma/action.h"
#include "sigma/fp.h"
#include "sigma/kem.h"

using namespace geodesic;
using namespace geodesic::sigma;

#ifndef GEODESIC_VECTORS_DIR
#define GEODESIC_VECTORS_DIR "tests/vectors"
#endif

namespace {

bool read_file_hex(const std::string& name, std::vector<uint8_t>* out) {
const std::string path = std::string(GEODESIC_VECTORS_DIR) + "/" + name;
FILE* f = std::fopen(path.c_str(), "rb");
if (f == nullptr) return false;
std::vector<uint8_t> v;
int hi = -1;
for (;;) {
const int c = std::fgetc(f);
if (c == EOF) break;
int d;
if (c >= '0' && c <= '9') { d = c - '0'; }
else if (c >= 'a' && c <= 'f') { d = c - 'a' + 10; }
else if (c >= 'A' && c <= 'F') { d = c - 'A' + 10; }
else { continue; }
if (hi < 0) {
hi = d;
} else {
v.push_back(static_cast<uint8_t>((hi << 4) | d));
hi = -1;
}
}
std::fclose(f);
*out = std::move(v);
return hi < 0;
}

/* Independent reconstruction of the rejection secret:
* SHA3-256(label || 0x02 || ct). */
void reject_hash(uint8_t out[kSsBytes], const uint8_t ct[kCtBytes]) {
core::Sponge sp;
sp.init(136, 0x06);
sp.absorb(reinterpret_cast<const uint8_t*>(kLabel), sizeof(kLabel) - 1);
const uint8_t domain = 0x02;
sp.absorb(&domain, 1);
sp.absorb(ct, kCtBytes);
sp.finalize();
sp.squeeze(out, kSsBytes);
}

void test_sizes() {
CHECK(kSkBytes == 37);
CHECK(kPkBytes == 64);
CHECK(kCtBytes == 64);
CHECK(kSsBytes == 32);
}

void test_roundtrip() {
for (int iter = 0; iter < 2; ++iter) {
uint8_t pk[kPkBytes], sk[kSkBytes], ct[kCtBytes];
uint8_t ss1[kSsBytes], ss2[kSsBytes];
CHECK(keypair(pk, sk));
CHECK(check_public(pk));
CHECK(encaps(ct, ss1, pk));
CHECK(decaps(ss2, sk, ct));
CHECK(std::memcmp(ss1, ss2, kSsBytes) == 0);
}
}

void test_derand() {
uint8_t seed1[32], seed2[32], esk[32];
for (int i = 0; i < 32; ++i) {
seed1[i] = static_cast<uint8_t>(i);
seed2[i] = static_cast<uint8_t>(0xA0 + i);
esk[i] = static_cast<uint8_t>(0x40 + i);
}
uint8_t pk_a[kPkBytes], sk_a[kSkBytes], pk_b[kPkBytes], sk_b[kSkBytes];
CHECK(keypair_derand(pk_a, sk_a, seed1));
CHECK(keypair_derand(pk_b, sk_b, seed1));
CHECK(std::memcmp(pk_a, pk_b, kPkBytes) == 0);
CHECK(std::memcmp(sk_a, sk_b, kSkBytes) == 0);
uint8_t pk_c[kPkBytes];
CHECK(derive_public(pk_c, sk_a));
CHECK(std::memcmp(pk_a, pk_c, kPkBytes) == 0);

uint8_t ct1[kCtBytes], ct2[kCtBytes], ss1[kSsBytes], ss2[kSsBytes];
CHECK(encaps_derand(ct1, ss1, pk_a, esk));
CHECK(encaps_derand(ct2, ss2, pk_a, esk));
CHECK(std::memcmp(ct1, ct2, kCtBytes) == 0);
CHECK(std::memcmp(ss1, ss2, kSsBytes) == 0);
uint8_t ss3[kSsBytes];
CHECK(decaps(ss3, sk_a, ct1));
CHECK(std::memcmp(ss1, ss3, kSsBytes) == 0);

/* Different ephemeral seed => different ciphertext and secret. */
uint8_t ct3[kCtBytes], ss4[kSsBytes];
CHECK(encaps_derand(ct3, ss4, pk_a, seed2));
CHECK(std::memcmp(ct1, ct3, kCtBytes) != 0);
CHECK(std::memcmp(ss1, ss4, kSsBytes) != 0);
}

void test_rejection() {
/* A curve that is almost certainly not supersingular: SHAKE256 output
* truncated below 2^504 < p. */
uint8_t ct[kCtBytes];
const char kBadLabel[] = "geodesic invalid curve";
core::shake256(ct, sizeof ct, reinterpret_cast<const uint8_t*>(kBadLabel),
sizeof(kBadLabel) - 1);
ct[kCtBytes - 1] = 0;
CHECK(!check_public(ct));
uint8_t ss[kSsBytes], want[kSsBytes];
uint8_t dummy_sk[kSkBytes] = {};
CHECK(!decaps(ss, dummy_sk, ct));
reject_hash(want, ct);
CHECK(std::memcmp(ss, want, kSsBytes) == 0);

/* A = 2 is the singular curve, A = 0 is accepted (the base curve). */
uint8_t two[kCtBytes] = {};
two[0] = 2;
CHECK(!check_public(two));
CHECK(!decaps(ss, dummy_sk, two));
uint8_t zero[kCtBytes] = {};
CHECK(check_public(zero));

/* A >= p is rejected by the canonical decoder. */
uint8_t big[kCtBytes];
std::memset(big, 0xFF, sizeof big);
CHECK(!check_public(big));
CHECK(!decaps(ss, dummy_sk, big));
CHECK(!encaps(ct, ss, big));

/* An invalid encapsulation key is rejected without writing outputs. */
uint8_t out_ct[kCtBytes], out_ss[kSsBytes];
std::memset(out_ct, 0x5A, sizeof out_ct);
std::memset(out_ss, 0x5A, sizeof out_ss);
CHECK(!encaps(out_ct, out_ss, big));
CHECK(out_ct[0] == 0x5A && out_ss[0] == 0x5A);
}

void test_sample_key() {
std::vector<uint8_t> sk, pk;
CHECK(read_file_hex("csidh512_sample_1.sk", &sk));
CHECK(read_file_hex("csidh512_sample_1.pk", &pk));
CHECK(sk.size() == kSkBytes);
CHECK(pk.size() == kPkBytes);
if (sk.size() != kSkBytes || pk.size() != kPkBytes) {
return;
}
CHECK(check_public(pk.data()));
uint8_t derived[kPkBytes];
CHECK(derive_public(derived, sk.data()));
CHECK(std::memcmp(derived, pk.data(), kPkBytes) == 0);

uint8_t ct[kCtBytes], ss1[kSsBytes], ss2[kSsBytes];
CHECK(encaps(ct, ss1, pk.data()));
CHECK(decaps(ss2, sk.data(), ct));
CHECK(std::memcmp(ss1, ss2, kSsBytes) == 0);
}

void test_tamper() {
uint8_t pk[kPkBytes], sk[kSkBytes], ct[kCtBytes];
uint8_t ss1[kSsBytes], ss2[kSsBytes];
CHECK(keypair(pk, sk));
CHECK(encaps(ct, ss1, pk));
uint8_t bad[kCtBytes];
bool found = false;
for (int pos = 0; pos < static_cast<int>(kCtBytes) && !found; ++pos) {
std::memcpy(bad, ct, kCtBytes);
bad[pos] ^= 0x01;
if (!check_public(bad)) {
found = true;
}
}
CHECK(found);
if (!found) {
return;
}
CHECK(!decaps(ss2, sk, bad));
uint8_t want[kSsBytes];
reject_hash(want, bad);
CHECK(std::memcmp(ss2, want, kSsBytes) == 0);
CHECK(std::memcmp(ss2, ss1, kSsBytes) != 0);
}

} // namespace

int test_sigma_kem() {
gt::begin_suite();
test_sizes();
test_derand();
test_rejection();
test_roundtrip();
test_sample_key();
test_tamper();
return gt::summary("sigma-kem");
}