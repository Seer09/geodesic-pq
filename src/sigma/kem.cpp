#include "sigma/kem.h"

#include <cstring>

#include "core/ct.h"
#include "core/keccak.h"
#include "core/random.h"

namespace geodesic::sigma {

namespace {

/* Domains keep the exponent stream and the transcript hashes apart. */
constexpr uint8_t kDomainEnc = 0x01;
constexpr uint8_t kDomainReject = 0x02;
constexpr uint8_t kDomainKeygen = 0x10;
constexpr uint8_t kDomainEncaps = 0x20;
constexpr uint8_t kDomainRandom = 0x30;

void absorb_label(core::Sponge* sp, uint8_t domain) noexcept {
sp->absorb(reinterpret_cast<const uint8_t*>(kLabel), sizeof(kLabel) - 1);
sp->absorb(&domain, 1);
}

/* One uniform digit in [-kMaxExponent, kMaxExponent] per prime. Each
* candidate is a byte of a SHAKE256 stream; bytes above 2*kMaxExponent are
* discarded, so every accepted digit has probability exactly 1/11. */
void sample_digits(core::Sponge* sp, Exponent* e) noexcept {
for (std::size_t i = 0; i < kNumPrimes;) {
uint8_t b;
sp->squeeze(&b, 1);
if (b > static_cast<uint8_t>(2 * kMaxExponent)) {
continue;
}
e->digits[i] = static_cast<int8_t>(static_cast<int>(b) - kMaxExponent);
++i;
}
}

void sample_from_seed(Exponent* e, uint8_t domain, const uint8_t seed[32]) noexcept {
core::Sponge sp;
sp.init(136, 0x1F); /* SHAKE256 */
absorb_label(&sp, domain);
sp.absorb(seed, 32);
sp.finalize();
sample_digits(&sp, e);
}

bool sample_fresh(Exponent* e) noexcept {
uint8_t seed[32];
if (!core::random_bytes(seed, sizeof seed)) {
return false;
}
sample_from_seed(e, kDomainRandom, seed);
core::secure_zero(seed, sizeof seed);
return true;
}

bool exponent_in_range(const Exponent* e) noexcept {
for (std::size_t i = 0; i < kNumPrimes; ++i) {
if (e->digits[i] < -kMaxExponent || e->digits[i] > kMaxExponent) {
return false;
}
}
return true;
}

/* ss = SHA3-256(label || domain || ct || z), z optional. */
void hash_transcript(uint8_t ss[kSsBytes], uint8_t domain,
const uint8_t ct[kCtBytes], const uint8_t* z) noexcept {
core::Sponge sp;
sp.init(136, 0x06); /* SHA3-256 */
absorb_label(&sp, domain);
sp.absorb(ct, kCtBytes);
if (z != nullptr) {
sp.absorb(z, kPkBytes);
}
sp.finalize();
sp.squeeze(ss, kSsBytes);
}

void derive_public_impl(uint8_t pk[kPkBytes], const Exponent* e) noexcept {
Fp base, out;
fp_zero(&base);
action(&out, &base, e);
fp_to_bytes(pk, &out);
}

int keypair_common(uint8_t* pk, uint8_t* sk, const Exponent* e) noexcept {
exponent_to_packed(sk, e);
derive_public_impl(pk, e);
return 1;
}

} // namespace

bool check_public(const uint8_t pk[kPkBytes]) noexcept {
return validate_bytes(pk);
}

bool keypair(uint8_t* pk, uint8_t* sk) noexcept {
Exponent e;
if (!sample_fresh(&e)) {
return false;
}
const int rc = keypair_common(pk, sk, &e);
core::secure_zero(&e, sizeof e);
return rc == 1;
}

bool keypair_derand(uint8_t* pk, uint8_t* sk,
const uint8_t seed[32]) noexcept {
Exponent e;
sample_from_seed(&e, kDomainKeygen, seed);
const int rc = keypair_common(pk, sk, &e);
core::secure_zero(&e, sizeof e);
return rc == 1;
}

bool derive_public(uint8_t* pk, const uint8_t* sk) noexcept {
Exponent e;
exponent_from_packed(&e, sk);
if (!exponent_in_range(&e)) {
core::secure_zero(&e, sizeof e);
return false;
}
derive_public_impl(pk, &e);
core::secure_zero(&e, sizeof e);
return true;
}

bool encaps_derand(uint8_t* ct, uint8_t* ss, const uint8_t* pk,
const uint8_t seed[32]) noexcept {
Fp base, pkf, ctf, z;
if (!fp_from_bytes(&pkf, pk) || !validate_bytes(pk)) {
return false;
}
Exponent e;
sample_from_seed(&e, kDomainEncaps, seed);
fp_zero(&base);
action(&ctf, &base, &e);
action(&z, &pkf, &e);
uint8_t ctbuf[kCtBytes];
uint8_t zbuf[kPkBytes];
fp_to_bytes(ctbuf, &ctf);
fp_to_bytes(zbuf, &z);
std::memcpy(ct, ctbuf, kCtBytes);
hash_transcript(ss, kDomainEnc, ctbuf, zbuf);
core::secure_zero(&e, sizeof e);
core::secure_zero(ctbuf, sizeof ctbuf);
core::secure_zero(zbuf, sizeof zbuf);
return true;
}

bool encaps(uint8_t* ct, uint8_t* ss, const uint8_t* pk) noexcept {
Exponent e;
if (!sample_fresh(&e)) {
return false;
}
Fp base, pkf, ctf, z;
if (!fp_from_bytes(&pkf, pk) || !validate_bytes(pk)) {
core::secure_zero(&e, sizeof e);
return false;
}
fp_zero(&base);
action(&ctf, &base, &e);
action(&z, &pkf, &e);
uint8_t ctbuf[kCtBytes];
uint8_t zbuf[kPkBytes];
fp_to_bytes(ctbuf, &ctf);
fp_to_bytes(zbuf, &z);
std::memcpy(ct, ctbuf, kCtBytes);
hash_transcript(ss, kDomainEnc, ctbuf, zbuf);
core::secure_zero(&e, sizeof e);
core::secure_zero(ctbuf, sizeof ctbuf);
core::secure_zero(zbuf, sizeof zbuf);
return true;
}

bool decaps(uint8_t* ss, const uint8_t* sk, const uint8_t* ct) noexcept {
Exponent e;
exponent_from_packed(&e, sk);
Fp cf;
const bool ok = exponent_in_range(&e) && fp_from_bytes(&cf, ct) &&
validate_bytes(ct);
if (!ok) {
/* Implicit rejection: a deterministic secret that depends only on the
* ciphertext, so an invalid ciphertext is indistinguishable from a
* valid one by the shared secret alone. */
hash_transcript(ss, kDomainReject, ct, nullptr);
core::secure_zero(&e, sizeof e);
return false;
}
Fp z;
action(&z, &cf, &e);
uint8_t zbuf[kPkBytes];
fp_to_bytes(zbuf, &z);
hash_transcript(ss, kDomainEnc, ct, zbuf);
core::secure_zero(&e, sizeof e);
core::secure_zero(zbuf, sizeof zbuf);
return true;
}

} // namespace geodesic::sigma
